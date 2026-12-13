"""Independent capture-binding corpus; identical excerpts do not establish provenance."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import random
import sqlite3

if __package__:
    from .adversarial import invoke_cli, snapshot
    from .project import audit, verify_inputs
else:
    from adversarial import invoke_cli, snapshot
    from project import audit, verify_inputs

SEED = 31132026
RECIPES = {
    'pristine': None, 'path-alias': None, 'license': None, 'coordinated-rewrite': None,
    'missing-capture': 'missing_file', 'altered-capture': 'hash_mismatch',
    'capture-substitution': 'derived_mismatch', 'derived-substitution': 'derived_mismatch',
    'source-substitution': 'source_substitution', 'newline-change': 'derived_mismatch',
    'unbound-metadata': 'provenance_unverified', 'web-extract': 'provenance_unverified',
    'blob-raw-valid': None, 'blob-alias-valid': None, 'blob-unused-valid': None,
    'blob-raw-corrupt': 'blob_hash_mismatch', 'blob-alias-corrupt': 'blob_hash_mismatch',
    'blob-unused-corrupt': 'blob_hash_mismatch', 'blob-shared-source': 'blob_hash_mismatch',
    'blob-unused-invalid-base64': 'invalid_capture', 'blob-unused-missing-content': 'invalid_capture',
    'blob-unused-unsupported': 'provenance_unverified',
    'metadata-null': None, 'metadata-missing-line': 'invalid_locator', 'metadata-bool-line': 'invalid_locator',
}
WARNINGS = {'unbound-metadata', 'web-extract', 'blob-unused-unsupported'}

# Held-out source-level shapes crossed with evidence representation, not binding helpers.
CAPTURE_SHAPES = {
    'unknown-encoding': 'provenance_unverified',
    'missing-encoding': 'provenance_unverified',
    'array-encoding': 'provenance_unverified',
    'truncated-json': 'invalid_json',
    'duplicate-json': 'invalid_json',
    'array-content': 'invalid_capture',
}
BASE64_WRAPPING = {
    'space': ' ', 'tab': '\t', 'lf': '\n', 'crlf': '\r\n',
    'nel': '\u0085', 'nbsp': '\u00a0', 'ogham': '\u1680', 'em': '\u2003',
    'ls': '\u2028', 'ps': '\u2029', 'nnbsp': '\u202f', 'ideographic': '\u3000',
    'vt': '\v', 'ff': '\f',
}
CAPTURE_SHAPES.update({f'base64-{name}': None if name in ('space', 'tab', 'lf', 'crlf') else 'invalid_capture'
                       for name in BASE64_WRAPPING})
CAPTURE_RECIPES = {f'capture-{mode}-{shape}': code
                   for mode in ('derived', 'raw', 'alias', 'unused')
                   for shape, code in CAPTURE_SHAPES.items()}
WARNINGS.update(name for name, code in CAPTURE_RECIPES.items() if code == 'provenance_unverified')

WEB_PATHS = {
    'plain': 'derived/web/alpha.txt', 'dot': './derived/web/alpha.txt',
    'double-slash': 'derived//web/alpha.txt', 'inner-dot': 'derived/./web/alpha.txt',
}
WEB_RECIPES = {f'web-{alias}-{shape}': code
               for alias in WEB_PATHS
               for shape, code in (('exact', 'provenance_unverified'),
                                   ('altered', 'quote_mismatch'),
                                   ('substitution', 'source_substitution'),
                                   ('label', 'invalid_locator'))}
WARNINGS.update(name for name in WEB_RECIPES if name.endswith('-exact'))

# Presence and value are independent: explicit null is data, absence is not.
METADATA_FIELDS = ('archived', 'full_name', 'id')
METADATA_RECIPES = {f'metadata-projection-{shape}-{mask}': code
                    for mask in range(1, 8)
                    for shape, code in (('null', None), ('missing', 'invalid_data_point'))}
METADATA_RECIPES.update({f'metadata-projection-license-{shape}': None
                         for shape in ('absent', 'null', 'empty', 'spdx-null')})
METADATA_RECIPES['metadata-projection-readme'] = 'invalid_data_point'

# Source identity must survive shared bytes, safe aliases and source-table ordering.
SHARED_RECIPES = {f'shared-{order}-{path}-{mode}-{integrity}': code
                  for order in ('first', 'last')
                  for path in ('plain', 'alias')
                  for mode in ('derived', 'raw', 'unused')
                  for integrity, code in (('valid', None), ('sha256', 'hash_mismatch'),
                                          ('blob', 'blob_hash_mismatch'))}

# A trusted manifest covers files even when no source/evidence/claim references them.
MANIFEST_PATHS = {
    'plain': 'auxiliary/orphan.bin', 'dot': './auxiliary/orphan.bin',
    'double': 'auxiliary//orphan.bin', 'inner': 'auxiliary/./orphan.bin',
}
MANIFEST_RECIPES = {f'manifest-{order}-{alias}-{mutation}': code
                    for order in ('first', 'last') for alias in MANIFEST_PATHS
                    for mutation, code in (('clean', None), ('changed', 'hash_mismatch'),
                                           ('missing', 'missing_file'))}

# Aliases share bytes, not digest obligations or diagnostic locations.
SHARED_MANIFEST_RECIPES = {f'manifest-shared-{order}-{alias}-{mutation}': code
                           for order in ('first', 'last')
                           for alias in ('dot', 'double', 'inner')
                           for mutation, code in (('clean', None), ('conflict', 'hash_mismatch'),
                                                  ('bothbad', 'hash_mismatch'), ('missing', 'missing_file'))}

# Shared missing bytes must remain detected across source/evidence/manifest consumers.
REFERENCED_FILE_RECIPES = {f'referenced-{order}-{spelling}-{state}': code
                           for order in ('first', 'last')
                           for spelling in ('plain', 'alias')
                           for state, code in (('clean', None), ('raw', 'missing_file'),
                                               ('local', 'missing_file'), ('both', 'missing_file'))}

# Capture binding may be cached; each evidence row still owns its quote/projection.
REPEATED_RECIPES = {f'repeated-{order}-{kind}-{spelling}-{state}': code
                    for order in ('first', 'last') for kind in ('quote', 'metadata')
                    for spelling in ('plain', 'alias')
                    for state, code in (('clean', None),
                                        ('altered', 'quote_mismatch' if kind == 'quote' else 'data_point_mismatch'),
                                        ('empty', 'invalid_quote' if kind == 'quote' else 'invalid_data_point'))}

# Claim edges retain multiplicity even though their source projection is a set.
GRAPH_RECIPES = {f'graph-{order}-{topology}-{state}': code
                 for order in ('forward', 'reverse') for topology in ('manyone', 'multisource')
                 for state, code in (('clean', None), ('duplicate-evidence', 'duplicate_reference'),
                                     ('duplicate-source', 'duplicate_reference'),
                                     ('omit', 'claim_source_mismatch'), ('extra', 'claim_source_mismatch'),
                                     ('dangling', 'missing_reference'))}

# Identifiers are exact JSON strings, not SQL-coercible numbers or normalized text.
IDENTITY_PAIRS = {
    'numeric': ('1', '01'), 'unicode': ('\u00e9', 'e\u0301'),
    'nul': ('id\0a', 'id\0b'), 'space': ('ID', 'id '),
}
IDENTITY_RECIPES = {f'identity-{order}-{family}-{state}': code
                    for order in ('forward', 'reverse') for family in IDENTITY_PAIRS
                    for state, code in (('clean', None), ('integer', 'missing_reference'),
                                        ('boolean', 'missing_reference'), ('null', 'missing_reference'),
                                        ('object', 'missing_reference'), ('duplicate', 'duplicate_reference'))}

# Duplicate rows remain auditable; references resolve to the first table occurrence.
TABLE_RECIPES = {f'table-{order}-{table}-{state}': code
                 for order in ('forward', 'reverse') for table in ('sources', 'evidence', 'claims')
                 for state, code in (('clean', None), ('duplicate', 'duplicate_identifier'),
                                     ('conflict', 'duplicate_identifier'), ('triple', 'duplicate_identifier'))}

# Namespaces are separate; invalid node IDs must never enter reference indexes.
NODE_VALUES = {'missing': None, 'null': None, 'integer': 1, 'boolean': True,
               'array': ['shared'], 'object': {'id': 'shared'}, 'whitespace': ' \t'}
NODE_RECIPES = {f'node-{order}-{table}-{state}': None if state == 'clean' else 'invalid_identifier'
                for order in ('forward', 'reverse') for table in ('sources', 'evidence', 'claims')
                for state in ('clean', *NODE_VALUES)}

# Reference containers are validated before relational edges are materialized.
CONTAINER_VALUES = {'missing': None, 'null': None, 'string': 'excerpt', 'integer': 1,
                    'boolean': True, 'object': {'id': 'excerpt'}, 'empty': []}
CONTAINER_RECIPES = {f'container-{order}-{field}-{state}': code
                     for order in ('forward', 'reverse') for field in ('evidence', 'source')
                     for state, code in (('clean', None),
                                         *((state, 'invalid_claim_references') for state in CONTAINER_VALUES),
                                         ('mixed', 'missing_reference'), ('duplicate', 'duplicate_reference'))}

# Held-out interactions: invalid/competing evidence nodes plus claim containers.
CROSS_RECIPES = {f'cross-{order}-{field}-{node}-{container}':
                 ('invalid_identifier' if node == 'invalid' else
                  'duplicate_identifier' if node == 'conflict' else code)
                 for order in ('forward', 'reverse') for field in ('evidence', 'source')
                 for node in ('clean', 'invalid', 'conflict')
                 for container, code in (('clean', None), ('missing', 'invalid_claim_references'),
                                         ('mixed', 'missing_reference'), ('duplicate', 'duplicate_reference'))}


def graph_obligations(root: Path):
    """Independent relational projection; compare diagnostic multiplicities per claim."""
    rows = {name: [json.loads(line) for line in (root / (name + '.jsonl')).read_bytes().split(b'\n') if line]
            for name in ('sources', 'evidence', 'claims')}
    db = sqlite3.connect(':memory:')
    issues = []
    try:
        # BLOB keys preserve JSON string identity, including NUL and Unicode forms.
        db.executescript('CREATE TABLE s(id BLOB); CREATE TABLE e(id BLOB,source BLOB);'
                         'CREATE TABLE r(id BLOB); CREATE TABLE d(id BLOB);'
                         'CREATE TABLE records(kind TEXT, line INTEGER, id BLOB, source BLOB);')
        for table, records in rows.items():
            key = {'sources': 'source_id', 'evidence': 'evidence_id', 'claims': 'claim_id'}[table]
            for line, row in enumerate(records, 1):
                value = row.get(key)
                if not isinstance(value, str) or not value.strip():
                    issues.append(('invalid_identifier', f'{table}.jsonl:{line}'))
                    continue
                source = row.get('source_id')
                db.execute('INSERT INTO records VALUES(?,?,?,?)',
                           (table, line, encode(value), encode(source) if isinstance(source, str) else None))
        duplicates = db.execute('SELECT kind,line FROM (SELECT kind,line,'
                                'row_number() OVER(PARTITION BY kind,id ORDER BY line) n FROM records) '
                                'WHERE n>1').fetchall()
        issues.extend(('duplicate_identifier', f'{table}.jsonl:{line}') for table, line in duplicates)
        db.execute("INSERT INTO s SELECT id FROM records WHERE kind='sources' GROUP BY id")
        db.execute("INSERT INTO e SELECT id,source FROM records WHERE kind='evidence' "
                   "AND line IN (SELECT min(line) FROM records WHERE kind='evidence' GROUP BY id)")
        for line, row in enumerate(rows['evidence'], 1):
            source = row.get('source_id')
            if not isinstance(source, str) or not db.execute('SELECT 1 FROM s WHERE id=?', (encode(source),)).fetchone():
                issues.append(('missing_reference', f'evidence.jsonl:{line}'))
        for line, claim in enumerate(rows['claims'], 1):
            db.execute('DELETE FROM r'); db.execute('DELETE FROM d')
            location = f'claims.jsonl:{line}'
            for table, known, field in (('r', 'e', 'evidence_ids'), ('d', 's', 'source_ids')):
                values = claim.get(field)
                if not isinstance(values, list) or not values:
                    issues.append(('invalid_claim_references', location))
                    continue
                strings = [v for v in values if isinstance(v, str)]
                issues.extend([('missing_reference', location)] * (len(values) - len(strings)))
                db.executemany(f'INSERT INTO {table} VALUES(?)', [(encode(v),) for v in strings])
                missing = db.execute(f'SELECT count(*) FROM {table} x LEFT JOIN {known} k ON x.id=k.id WHERE k.id IS NULL').fetchone()[0]
                duplicate = db.execute(f'SELECT coalesce(sum(n-1),0) FROM (SELECT count(*) n FROM {table} GROUP BY id)').fetchone()[0]
                issues.extend([('missing_reference', location)] * missing)
                issues.extend([('duplicate_reference', location)] * duplicate)
            difference = db.execute('SELECT source FROM r JOIN e ON r.id=e.id WHERE source IS NOT NULL EXCEPT SELECT id FROM d').fetchall()
            reverse = db.execute('SELECT id FROM d EXCEPT SELECT source FROM r JOIN e ON r.id=e.id').fetchall()
            declared = claim.get('source_ids')
            if isinstance(declared, list) and all(isinstance(v, str) for v in declared) and (difference or reverse):
                issues.append(('claim_source_mismatch', location))
    finally:
        db.close()
    return sorted(issues)


def encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(',', ':')).encode() + b'\n'


def capture(content):
    return encode({'response': {'encoding': 'base64', 'content': base64.b64encode(content).decode()}})


def build(root: Path, recipe: str, token: str):
    root.mkdir(parents=True, exist_ok=False)
    # Both sources deliberately share the entire excerpt, but not surrounding bytes.
    texts = {name: f'{name}:{token}\nShared exact excerpt.\n{name} footer\n'.encode()
             for name in ('alpha', 'beta')}
    files, sources = {}, []
    for name, text in texts.items():
        raw = f'raw/projects/{name}/readme.json'
        files[raw] = capture(text)
        files[f'derived/projects/{name}/README.md'] = text
        sources.append(dict(source_id=name, canonical_locator=f'https://example.invalid/{name}',
                            raw_file=raw, sha256=hashlib.sha256(files[raw]).hexdigest(),
                            git_blob_sha=hashlib.sha1(b'blob %d\0' % len(text) + text).hexdigest()))
    evidence = dict(evidence_id='excerpt', source_id='alpha', evidence_type='direct_quote',
                    local_path='derived/projects/alpha/README.md', locator='README.md:L2',
                    line=2, quote='Shared exact excerpt.')
    claim = dict(claim_id='claim', evidence_ids=['excerpt'], source_ids=['alpha'])
    evidence_rows = [evidence]
    claim_rows = [claim]
    baseline = dict(files)
    if recipe == 'path-alias':
        sources[0]['raw_file'] = './raw/projects/alpha/readme.json'
        evidence['local_path'] = 'derived//projects/./alpha/README.md'
    elif recipe == 'license':
        sources[0]['raw_file'] = 'raw/projects/alpha/license.json'
        files[sources[0]['raw_file']] = files.pop('raw/projects/alpha/readme.json')
        evidence.update(local_path='derived/projects/alpha/LICENSE.txt', locator='LICENSE.md:L2')
        files[evidence['local_path']] = files.pop('derived/projects/alpha/README.md')
    elif recipe == 'coordinated-rewrite':
        replacement = texts['alpha'].replace(b'alpha footer', b'rewritten footer')
        files[sources[0]['raw_file']] = capture(replacement)
        files[evidence['local_path']] = replacement
        sources[0]['sha256'] = hashlib.sha256(files[sources[0]['raw_file']]).hexdigest()
        sources[0]['git_blob_sha'] = hashlib.sha1(b'blob %d\0' % len(replacement) + replacement).hexdigest()
    elif recipe == 'missing-capture':
        del files[sources[0]['raw_file']]
    elif recipe == 'altered-capture':
        files[sources[0]['raw_file']] += b' '
    elif recipe == 'capture-substitution':
        files[sources[0]['raw_file']] = files[sources[1]['raw_file']]
        sources[0]['sha256'] = sources[1]['sha256']
    elif recipe == 'derived-substitution':
        files[evidence['local_path']] = texts['beta']
    elif recipe == 'source-substitution':
        evidence['source_id'] = 'beta'
        claim['source_ids'] = ['beta']
    elif recipe == 'newline-change':
        files[evidence['local_path']] = texts['alpha'].replace(b'\n', b'\r\n')
    elif recipe == 'unbound-metadata':
        metadata = dict(archived=False, full_name='synthetic/alpha', id=17, license={'spdx_id': 'MIT'})
        local = 'raw/projects/alpha/metadata.json'
        files[local] = encode({'response': metadata})
        evidence.update(evidence_type='data_point', local_path=local, locator='GitHub repository metadata',
                        line=None, quote=encode(dict(archived=False, full_name='synthetic/alpha',
                                                     id=17, license_spdx_api='MIT')).decode())
    elif recipe == 'web-extract' or recipe in WEB_RECIPES:
        raw, local = 'raw/web/alpha.html', 'derived/web/alpha.txt'
        files[raw] = b'<p>Shared exact excerpt.</p>'
        files[local] = b'Shared exact excerpt.\n'
        sources[0].update(raw_file=raw, sha256=hashlib.sha256(files[raw]).hexdigest())
        del sources[0]['git_blob_sha']
        evidence.update(local_path=local, locator='extracted text:L1', line=1)
        if recipe in WEB_RECIPES:
            alias, shape = next((alias, recipe[len('web-' + alias + '-'):])
                                for alias in WEB_PATHS if recipe.startswith('web-' + alias + '-'))
            evidence['local_path'] = WEB_PATHS[alias]
            if shape == 'altered':
                evidence['quote'] = 'Missing exact excerpt.'
            elif shape == 'substitution':
                evidence['local_path'] = evidence['local_path'].replace('alpha.txt', 'beta.txt')
                files['derived/web/beta.txt'] = files[local]
            elif shape == 'label':
                evidence['locator'] = 'unrelated text:L1'
    elif recipe in SHARED_RECIPES:
        _, order, path, mode, integrity = recipe.split('-')
        shadow = dict(sources[0], source_id='shadow')
        if path == 'alias':
            shadow['raw_file'] = './raw//projects/./alpha/readme.json'
        if integrity == 'sha256':
            shadow['sha256'] = '0' * 64
        elif integrity == 'blob':
            shadow['git_blob_sha'] = '0' * 40
        sources.insert(0 if order == 'first' else len(sources), shadow)
        if mode == 'raw':
            evidence.update(source_id='shadow', local_path=shadow['raw_file'],
                            locator='readme.json:L1', line=1, quote='base64')
            claim['source_ids'] = ['shadow']
        elif mode == 'unused':
            evidence.update(source_id='beta', local_path='derived/projects/beta/README.md')
            claim['source_ids'] = ['beta']
    elif recipe.startswith('blob-'):
        if recipe.startswith('blob-unused-'):
            # Alpha remains registered, but no evidence or claim references it.
            evidence.update(source_id='beta', local_path='derived/projects/beta/README.md')
            claim['source_ids'] = ['beta']
        elif recipe.startswith(('blob-raw-', 'blob-alias-')):
            evidence.update(local_path=('./' if recipe.startswith('blob-alias-') else '') + sources[0]['raw_file'],
                            locator='readme.json:L1', line=1, quote='base64')
        if recipe.endswith('-corrupt'):
            sources[0]['git_blob_sha'] = '0' * 40
        elif recipe == 'blob-shared-source':
            sources.append(dict(sources[0], source_id='alias', git_blob_sha='0' * 40))
        elif recipe in ('blob-unused-invalid-base64', 'blob-unused-missing-content', 'blob-unused-unsupported'):
            response = {'encoding': 'base64', 'content': '!invalid!'}
            if recipe == 'blob-unused-missing-content':
                del response['content']
            elif recipe == 'blob-unused-unsupported':
                response['encoding'] = 'unknown'
            raw = sources[0]['raw_file']
            files[raw] = encode({'response': response})
            sources[0]['sha256'] = hashlib.sha256(files[raw]).hexdigest()
    elif recipe.startswith('metadata-'):
        local = 'raw/projects/alpha/metadata.json'
        projection = dict(archived=False, full_name='synthetic/alpha', id=17, license_spdx_api='MIT')
        response = dict(archived=False, full_name='synthetic/alpha', id=17, license={'spdx_id': 'MIT'})
        if recipe in METADATA_RECIPES:
            shape = recipe.removeprefix('metadata-projection-')
            if shape.startswith(('null-', 'missing-')):
                mode, mask = shape.split('-')
                for bit, field in enumerate(METADATA_FIELDS):
                    if int(mask) & (1 << bit):
                        projection[field] = None
                        if mode == 'null':
                            response[field] = None
                        else:
                            del response[field]
            elif shape.startswith('license-'):
                projection['license_spdx_api'] = None
                if shape == 'license-absent':
                    del response['license']
                else:
                    response['license'] = {'license-null': None, 'license-empty': {},
                                           'license-spdx-null': {'spdx_id': None}}[shape]
            elif shape == 'readme':
                local = sources[0]['raw_file']
                response = json.loads(files[local])['response']
                projection = dict.fromkeys(projection)
        files[local] = encode({'response': response})
        sources[0].update(raw_file=local, sha256=hashlib.sha256(files[local]).hexdigest())
        del sources[0]['git_blob_sha']
        evidence.update(evidence_type='data_point', local_path=local, locator='GitHub repository metadata',
                        line=None, quote=encode(projection).decode())
        if recipe == 'metadata-missing-line':
            del evidence['line']
        elif recipe == 'metadata-bool-line':
            evidence['line'] = False
    elif recipe in REPEATED_RECIPES:
        _, order, kind, spelling, state = recipe.split('-')
        if kind == 'metadata':
            local = 'raw/projects/alpha/metadata.json'
            projection = dict(archived=False, full_name='synthetic/alpha', id=17, license_spdx_api='MIT')
            files[local] = encode({'response': dict(archived=False, full_name='synthetic/alpha',
                                                   id=17, license={'spdx_id': 'MIT'})})
            sources[0].update(raw_file=local, sha256=hashlib.sha256(files[local]).hexdigest())
            del sources[0]['git_blob_sha']
            evidence.update(evidence_type='data_point', local_path=local,
                            locator='GitHub repository metadata', line=None, quote=encode(projection).decode())
        repeated = dict(evidence, evidence_id='repeated-excerpt')
        if spelling == 'alias':
            repeated['local_path'] = './' + repeated['local_path'].replace('/', '//', 1)
        if state == 'altered':
            repeated['quote'] = ('Absent exact excerpt.' if kind == 'quote' else
                                 encode(dict(projection, id=18)).decode())
        elif state == 'empty':
            repeated['quote'] = '' if kind == 'quote' else '{}'
        evidence_rows.insert(0 if order == 'first' else len(evidence_rows), repeated)
        claim['evidence_ids'] = [row['evidence_id'] for row in evidence_rows]
    elif recipe in CROSS_RECIPES:
        _, order, field, node, container = recipe.split('-')
        second = dict(evidence, evidence_id='second', source_id='beta',
                      local_path='derived/projects/beta/README.md')
        evidence_rows.append(second)
        claim_rows.append(dict(claim_id='anchor', evidence_ids=['second'], source_ids=['beta']))
        if node == 'invalid':
            evidence['evidence_id'] = None
            evidence_rows.append(dict(evidence))
        elif node == 'conflict':
            evidence_rows.append(dict(second, evidence_id='excerpt'))
        if order == 'reverse':
            sources.reverse(); evidence_rows.reverse(); claim_rows.reverse()
        # Select the first competing valid record without normalizing its identity.
        if node == 'conflict':
            claim['source_ids'] = [next(row['source_id'] for row in evidence_rows
                                        if row['evidence_id'] == 'excerpt')]
        key = field + '_ids'
        if container == 'missing':
            del claim[key]
        elif container == 'mixed':
            claim[key] = [claim[key][0], {'id': claim[key][0]}, claim[key][0]]
        elif container == 'duplicate':
            claim[key] *= 3
        if order == 'reverse':
            for row in claim_rows:
                for key in ('evidence_ids', 'source_ids'):
                    if isinstance(row.get(key), list):
                        row[key].reverse()
    elif recipe in CONTAINER_RECIPES:
        _, order, field, state = recipe.split('-')
        evidence_rows.append(dict(evidence, evidence_id='second', source_id='beta',
                                  local_path='derived/projects/beta/README.md'))
        claim_rows.append(dict(claim_id='anchor', evidence_ids=['second'], source_ids=['beta']))
        key = field + '_ids'
        if state == 'missing':
            del claim[key]
        elif state in CONTAINER_VALUES:
            claim[key] = CONTAINER_VALUES[state]
        elif state == 'mixed':
            claim[key] = [claim[key][0], 1, claim[key][0]]
        elif state == 'duplicate':
            claim[key] *= 3
        if order == 'reverse':
            sources.reverse(); evidence_rows.reverse(); claim_rows.reverse()
            for row in claim_rows:
                for name in ('evidence_ids', 'source_ids'):
                    if isinstance(row.get(name), list):
                        row[name].reverse()
    elif recipe in NODE_RECIPES:
        _, order, table, state = recipe.split('-')
        sources[0]['source_id'] = 'shared'
        evidence.update(evidence_id='shared', source_id='shared')
        claim.update(claim_id='shared', evidence_ids=['shared'], source_ids=['shared'])
        evidence_rows.append(dict(evidence, evidence_id='second', source_id='beta',
                                  local_path='derived/projects/beta/README.md'))
        claim_rows.append(dict(claim_id='anchor', evidence_ids=['second'], source_ids=['beta']))
        if state != 'clean':
            records = {'sources': sources, 'evidence': evidence_rows, 'claims': claim_rows}[table]
            key = {'sources': 'source_id', 'evidence': 'evidence_id', 'claims': 'claim_id'}[table]
            if state == 'missing':
                del records[0][key]
            else:
                records[0][key] = NODE_VALUES[state]
            records.append(dict(records[0]))
            if table == 'sources':
                evidence['source_id'] = NODE_VALUES[state]
                claim['source_ids'] = [NODE_VALUES[state]]
            elif table == 'evidence':
                claim['evidence_ids'] = [NODE_VALUES[state]]
        if order == 'reverse':
            sources.reverse(); evidence_rows.reverse(); claim_rows.reverse()
    elif recipe in TABLE_RECIPES:
        _, order, table, state = recipe.split('-')
        evidence_rows.append(dict(evidence, evidence_id='second', source_id='beta',
                                  local_path='derived/projects/beta/README.md'))
        claim_rows.append(dict(claim, claim_id='second-claim', evidence_ids=['second'], source_ids=['beta']))
        records = {'sources': sources, 'evidence': evidence_rows, 'claims': claim_rows}[table]
        if state != 'clean':
            repeated = dict(records[0] if state != 'conflict' else records[1])
            key = {'sources': 'source_id', 'evidence': 'evidence_id', 'claims': 'claim_id'}[table]
            repeated[key] = records[0][key]
            records.append(repeated)
            if state == 'triple':
                records.append(dict(repeated))
        if order == 'reverse':
            sources.reverse(); evidence_rows.reverse(); claim_rows.reverse()
        # Consumer expectations derive from the first occurrence, not the last duplicate.
        if table == 'sources':
            first = next(row for row in sources if row['source_id'] == 'alpha')
            evidence['local_path'] = first['raw_file'].replace('raw/', 'derived/').replace('readme.json', 'README.md')
        elif table == 'evidence':
            first = next(row for row in evidence_rows if row['evidence_id'] == 'excerpt')
            claim['source_ids'] = [first['source_id']]
    elif recipe in IDENTITY_RECIPES:
        _, order, family, state = recipe.split('-')
        first, second = IDENTITY_PAIRS[family]
        sources[0]['source_id'], sources[1]['source_id'] = first, second
        evidence.update(evidence_id=first, source_id=first)
        evidence_rows.append(dict(evidence, evidence_id=second, source_id=second,
                                  local_path='derived/projects/beta/README.md'))
        claim.update(evidence_ids=[first, second], source_ids=[first, second])
        claim_rows = [dict(claim_id='anchor', evidence_ids=[second], source_ids=[second]), claim]
        if state == 'duplicate':
            claim['evidence_ids'] += [first, first]
            claim['source_ids'] += [second, second]
        elif state != 'clean':
            value = {'integer': 1, 'boolean': True, 'null': None, 'object': {'id': first}}[state]
            claim['evidence_ids'].append(value)
            claim['source_ids'].append(value)
        if order == 'reverse':
            sources.reverse(); evidence_rows.reverse(); claim_rows.reverse()
            claim['evidence_ids'].reverse(); claim['source_ids'].reverse()
    elif recipe in GRAPH_RECIPES:
        _, order, topology, state = recipe.split('-', 3)
        sources.append(dict(sources[1], source_id='gamma'))
        second = dict(evidence, evidence_id='second')
        if topology == 'multisource':
            second.update(source_id='beta', local_path='derived/projects/beta/README.md')
        evidence_rows.append(second)
        claim.update(evidence_ids=['excerpt', 'second'],
                     source_ids=['alpha'] if topology == 'manyone' else ['alpha', 'beta'])
        anchor = dict(claim_id='anchor', evidence_ids=['excerpt'], source_ids=['alpha'])
        claim_rows = [anchor, claim]
        if state == 'duplicate-evidence':
            claim['evidence_ids'] += ['second', 'second']
        elif state == 'duplicate-source':
            claim['source_ids'] += ['alpha', 'alpha']
        elif state == 'omit':
            claim['source_ids'] = ['gamma'] if topology == 'manyone' else ['alpha']
        elif state == 'extra':
            claim['source_ids'].append('gamma')
        elif state == 'dangling':
            claim['evidence_ids'] = ['absent', 'absent']
        if order == 'reverse':
            sources.reverse(); evidence_rows.reverse(); claim_rows.reverse()
            claim['evidence_ids'].reverse(); claim['source_ids'].reverse()
    elif recipe in REFERENCED_FILE_RECIPES:
        _, order, spelling, state = recipe.split('-')
        raw, local = sources[0]['raw_file'], evidence['local_path']
        raw_alias = './raw//projects/./alpha/readme.json' if spelling == 'alias' else raw
        local_alias = './derived//projects/./alpha/README.md' if spelling == 'alias' else local
        sources.insert(0 if order == 'first' else len(sources),
                       dict(sources[0], source_id='shadow', raw_file=raw_alias))
        evidence_rows.append(dict(evidence, evidence_id='shadow-excerpt', source_id='shadow',
                                  local_path=local_alias))
        claim.update(evidence_ids=['excerpt', 'shadow-excerpt'], source_ids=['alpha', 'shadow'])
        entries = [(raw, hashlib.sha256(files[raw]).hexdigest()),
                   (local, hashlib.sha256(files[local]).hexdigest()),
                   ('raw/projects/beta/readme.json',
                    hashlib.sha256(files['raw/projects/beta/readme.json']).hexdigest())]
        files['input_hashes.json'] = encode(dict(entries if order == 'first' else reversed(entries)))
        if state in ('raw', 'both'):
            del files[raw]
        if state in ('local', 'both'):
            del files[local]
    elif recipe in SHARED_MANIFEST_RECIPES:
        _, _, order, alias, mutation = recipe.split('-')
        orphan = b'Shared manifest bytes\x00\xff\r\n' + token.encode()
        expected = hashlib.sha256(orphan).hexdigest()
        wrong = hashlib.sha256(orphan + b'changed').hexdigest()
        entries = [('auxiliary/orphan.bin', wrong if mutation == 'bothbad' else expected),
                   (MANIFEST_PATHS[alias], wrong if mutation in ('conflict', 'bothbad') else expected)]
        if order == 'last':
            entries.reverse()
        entries.append((sources[0]['raw_file'], sources[0]['sha256']))
        files['input_hashes.json'] = encode(dict(entries))
        if mutation != 'missing':
            files['auxiliary/orphan.bin'] = orphan
    elif recipe in MANIFEST_RECIPES:
        _, order, alias, mutation = recipe.split('-')
        orphan = b'Unreferenced synthetic bytes\x00\xff\r\n' + token.encode()
        path = 'auxiliary/orphan.bin'
        entries = [(MANIFEST_PATHS[alias], hashlib.sha256(orphan).hexdigest()),
                   (sources[0]['raw_file'], sources[0]['sha256'])]
        files['input_hashes.json'] = encode(dict(entries if order == 'first' else reversed(entries)))
        if mutation != 'missing':
            files[path] = orphan if mutation == 'clean' else orphan.replace(b'synthetic', b'SYNTHETIC')
    elif recipe.startswith('capture-'):
        _, mode, shape = recipe.split('-', 2)
        raw = sources[0]['raw_file']
        response = json.loads(files[raw])['response']
        if shape == 'unknown-encoding':
            response['encoding'] = 'unsupported'
        elif shape == 'missing-encoding':
            del response['encoding']
        elif shape == 'array-encoding':
            response['encoding'] = ['base64']
        elif shape == 'array-content':
            response['content'] = [response['content']]
        elif shape.startswith('base64-'):
            text = response['content']
            response['content'] = text[:4] + BASE64_WRAPPING[shape[7:]] + text[4:]
        files[raw] = encode({'response': response})
        if shape == 'truncated-json':
            files[raw] = b'{"response":'
        elif shape == 'duplicate-json':
            files[raw] = b'{"response":{},"response":' + encode(response).rstrip(b'\n') + b'}\n'
        sources[0]['sha256'] = hashlib.sha256(files[raw]).hexdigest()
        if mode in ('raw', 'alias'):
            evidence.update(local_path=('./' if mode == 'alias' else '') + raw,
                            locator='readme.json:L1', line=1, quote='{')
        elif mode == 'unused':
            evidence.update(source_id='beta', local_path='derived/projects/beta/README.md')
            claim['source_ids'] = ['beta']
    elif recipe != 'pristine':
        raise ValueError(recipe)
    files.update({'sources.jsonl': b''.join(map(encode, sources)),
                  'evidence.jsonl': b''.join(map(encode, evidence_rows)),
                  'claims.jsonl': b''.join(map(encode, claim_rows))})
    # Create each parent once; repeated mkdir(parents=True) performs redundant I/O.
    for parent in {Path(name).parent for name in files}:
        (root / parent).mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (root / name).write_bytes(data)
    # A baseline outside ROOT is authoritative only for this deliberately rewritten case.
    return {name: hashlib.sha256(data).hexdigest() for name, data in baseline.items()}


def matches(report, expected, warning):
    return (report['truth_certified'] is False and report['network_accessed'] is False
            and report['ok'] == (expected is None or warning)
            and report['complete'] == (expected is None)
            and (expected is None or report['issue_counts'].get(expected, 0) > 0))


def run(output: Path, shard: tuple[int, int] = (0, 1)):
    output.mkdir(parents=True, exist_ok=False)
    rng = random.Random(SEED)
    outcomes, false_positives, missed = [], [], []
    index = 0
    for group in range(3):
        token = ''.join(rng.choice('abcXYZ019') for _ in range(16))
        recipes = {**RECIPES, **CAPTURE_RECIPES, **WEB_RECIPES, **METADATA_RECIPES,
                   **SHARED_RECIPES, **MANIFEST_RECIPES, **SHARED_MANIFEST_RECIPES,
                   **REFERENCED_FILE_RECIPES, **REPEATED_RECIPES, **GRAPH_RECIPES,
                   **IDENTITY_RECIPES, **TABLE_RECIPES, **NODE_RECIPES,
                   **CONTAINER_RECIPES, **CROSS_RECIPES} if group == 0 else RECIPES
        for recipe, expected in recipes.items():
            selected = index % shard[1] == shard[0]
            index += 1
            if not selected:
                continue
            name = f'{group:02}-{recipe}'
            root = output / 'cases' / name
            trusted = build(root, recipe, token)
            before = snapshot(root)
            report = audit(root)
            code, stdout, stderr = invoke_cli(Path(__file__).with_name('project.py'), 'audit', root)
            (output / (name + '.log')).write_text(stdout + stderr, encoding='utf-8')
            warning = recipe in WARNINGS
            passed = (matches(report, expected, warning) and json.loads(stdout) == report
                      and code == (0 if expected is None or warning else 1))
            if recipe in METADATA_RECIPES:
                passed = passed and report['counts']['verified_data_points'] == (1 if expected is None else 0)
            if recipe in SHARED_RECIPES:
                # Exactly one bad source: never leak its hash to an alias or suppress it.
                expected_issues = [] if expected is None else [dict(
                    code=expected, location='sources.jsonl:' + ('1' if recipe.startswith('shared-first-') else '3'))]
                actual_issues = [dict(code=issue['code'], location=issue['location']) for issue in report['issues']]
                passed = passed and actual_issues == expected_issues
            if recipe in MANIFEST_RECIPES or recipe in SHARED_MANIFEST_RECIPES:
                shared = recipe in SHARED_MANIFEST_RECIPES
                if shared:
                    _, _, order, alias, mutation = recipe.split('-')
                    paths = ['auxiliary/orphan.bin', MANIFEST_PATHS[alias]]
                    if order == 'last':
                        paths.reverse()
                    failing = (paths if mutation in ('bothbad', 'missing') else
                               [MANIFEST_PATHS[alias]] if mutation == 'conflict' else [])
                else:
                    _, _, alias, mutation = recipe.split('-')
                    failing = [] if expected is None else [MANIFEST_PATHS[alias]]
                manifest = output / (name + '-trusted.json')
                manifest.write_bytes((root / 'input_hashes.json').read_bytes())
                explicit = verify_inputs(root, manifest)
                verify_code, verify_stdout, verify_stderr = invoke_cli(
                    Path(__file__).with_name('project.py'), 'verify-inputs', root, manifest)
                (output / (name + '-verify.log')).write_text(verify_stdout + verify_stderr, encoding='utf-8')
                expected_issues = [dict(code=expected, location='input_hashes.json:' + path) for path in failing]
                actual_issues = [dict(code=issue['code'], location=issue['location']) for issue in report['issues']]
                explicit_issues = [dict(code=issue['code'], location=issue['location']) for issue in explicit['issues']]
                passed = (passed and actual_issues == explicit_issues == expected_issues
                          and explicit['ok'] == (expected is None)
                          and explicit['checked_files'] == (1 if mutation == 'missing' else 3 if shared else 2)
                          and verify_code == (0 if expected is None else 1)
                          and json.loads(verify_stdout) == explicit)
            if recipe in REFERENCED_FILE_RECIPES:
                _, order, spelling, state = recipe.split('-')
                raw, local = 'raw/projects/alpha/readme.json', 'derived/projects/alpha/README.md'
                absent = ({raw} if state == 'raw' else {local} if state == 'local' else
                          {raw, local} if state == 'both' else set())
                detected = {path for path in absent if any(
                    issue['code'] == 'missing_file' and issue['detail'] == 'Cannot read ' + path
                    for issue in report['issues'])}
                manifest = output / (name + '-trusted.json')
                manifest.write_bytes((root / 'input_hashes.json').read_bytes())
                explicit = verify_inputs(root, manifest)
                verify_code, verify_stdout, verify_stderr = invoke_cli(
                    Path(__file__).with_name('project.py'), 'verify-inputs', root, manifest)
                (output / (name + '-verify.log')).write_text(verify_stdout + verify_stderr, encoding='utf-8')
                explicit_paths = {issue['location'].removeprefix('input_hashes.json:')
                                  for issue in explicit['issues'] if issue['code'] == 'missing_file'}
                passed = (passed and detected == absent and explicit_paths == absent
                          and explicit['ok'] == (state == 'clean')
                          and explicit['checked_files'] == 3 - len(absent)
                          and report['counts']['verified_quotes'] == (0 if local in absent else 2)
                          and verify_code == (0 if state == 'clean' else 1)
                          and json.loads(verify_stdout) == explicit)
            if recipe in REPEATED_RECIPES:
                _, order, kind, spelling, state = recipe.split('-')
                expected_issues = [] if expected is None else [dict(
                    code=expected, location='evidence.jsonl:' + ('1' if order == 'first' else '2'))]
                actual_issues = [dict(code=issue['code'], location=issue['location']) for issue in report['issues']]
                verified = 'verified_quotes' if kind == 'quote' else 'verified_data_points'
                other = 'verified_data_points' if kind == 'quote' else 'verified_quotes'
                passed = (passed and actual_issues == expected_issues
                          and report['counts'][verified] == (2 if state == 'clean' else 1)
                          and report['counts'][other] == 0 and report['counts']['evidence'] == 2)
            if recipe in GRAPH_RECIPES or recipe in IDENTITY_RECIPES or recipe in CONTAINER_RECIPES:
                actual_issues = sorted((issue['code'], issue['location']) for issue in report['issues'])
                passed = (passed and actual_issues == graph_obligations(root)
                          and report['counts']['verified_quotes'] == 2
                          and report['counts']['claims'] == 2 and report['counts']['evidence'] == 2)
            if recipe in TABLE_RECIPES or recipe in NODE_RECIPES or recipe in CROSS_RECIPES:
                actual_issues = sorted((issue['code'], issue['location']) for issue in report['issues'])
                rows = {table: [json.loads(line) for line in (root / (table + '.jsonl')).read_bytes().splitlines()]
                        for table in ('sources', 'evidence', 'claims')}
                passed = (passed and actual_issues == graph_obligations(root)
                          and report['counts']['verified_quotes'] == len(rows['evidence'])
                          and all(report['counts'][table] == len(records) for table, records in rows.items()))
            baseline_detected = None
            if recipe == 'coordinated-rewrite':
                manifest = output / (name + '-trusted.json')
                manifest.write_bytes(encode(trusted))
                trusted_report = verify_inputs(root, manifest)
                baseline_detected = (not trusted_report['ok'] and
                                     sum(row['code'] == 'hash_mismatch' for row in trusted_report['issues']) == 2)
                passed = passed and baseline_detected
            unchanged = before == snapshot(root)
            passed = passed and unchanged
            if not passed:
                (false_positives if expected is None else missed).append(name)
            outcomes.append(dict(case=name, expected_code=expected,
                                 expected_detection='warning' if warning else 'error' if expected else 'complete',
                                 passed=passed, input_unchanged=unchanged, api_report=report,
                                 external_baseline_detected=baseline_detected,
                                 cli_transport='in-process script entry point', cli_exit=code))
    result = dict(scope='synthetic capture-binding oracle only; no authenticity, truth, demand or real accuracy',
                  seed=SEED, ok=all(row['passed'] for row in outcomes),
                  controls=sum(row['expected_code'] is None for row in outcomes),
                  corruptions=sum(row['expected_code'] is not None for row in outcomes),
                  false_positives=false_positives, missed_corruptions=missed,
                  error_cases=sum(row['expected_detection'] == 'error' for row in outcomes),
                  warning_cases=sum(row['expected_detection'] == 'warning' for row in outcomes),
                  missed_errors=[row['case'] for row in outcomes if row['expected_detection'] == 'error' and not row['passed']],
                  missed_warnings=[row['case'] for row in outcomes if row['expected_detection'] == 'warning' and not row['passed']],
                  checks=outcomes)
    (output / 'measurements.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    return result


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--shard', type=int, nargs=2, default=(0, 1), metavar=('INDEX', 'COUNT'))
    args = parser.parse_args()
    if not 0 <= args.shard[0] < args.shard[1]:
        parser.error('require 0 <= shard index < count')
    result = run(args.output, tuple(args.shard))
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['ok'] else 1)
