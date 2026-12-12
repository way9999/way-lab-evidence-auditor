"""Deterministic synthetic provenance fixtures and independently stored mutations."""
from __future__ import annotations

import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path


def write_json(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=True, indent=2) + '\n', encoding='utf-8', newline='\n')


def write_rows(root: Path, name: str, rows: list[dict]):
    (root / (name + '.jsonl')).write_text(''.join(json.dumps(x, ensure_ascii=True) + '\n' for x in rows), encoding='utf-8', newline='\n')


def fixture(root: Path) -> dict[str, list[dict]]:
    root.mkdir(parents=True, exist_ok=True)
    sources, evidence = [], []
    for name in ('alpha', 'beta'):
        # Matching quoted lines in distinct sources catch substitution even when quote search succeeds.
        content = f'# {name}\nExact offline quotation.\nSecond line.\n'.encode()
        raw = f'raw/projects/{name}/readme.json'
        local = f'derived/projects/{name}/README.md'
        (root / raw).parent.mkdir(parents=True, exist_ok=True)
        (root / local).parent.mkdir(parents=True, exist_ok=True)
        blob = hashlib.sha1(b'blob ' + str(len(content)).encode() + b'\0' + content).hexdigest()
        write_json(root / raw, {'response': {'encoding': 'base64', 'content': base64.b64encode(content).decode(), 'sha': blob}})
        (root / local).write_bytes(content)
        sources.append(dict(source_id=name, canonical_locator=f'https://example.invalid/{name}',
                            raw_file=raw, sha256=hashlib.sha256((root / raw).read_bytes()).hexdigest(), git_blob_sha=blob))
        evidence.append(dict(evidence_id='quote-' + name, source_id=name, local_path=local,
                             locator='README.md:L2', line=2, quote='Exact offline quotation.', evidence_type='direct_quote'))
    metadata = 'raw/projects/alpha/metadata.json'
    write_json(root / metadata, {'response': {'id': 1, 'full_name': 'synthetic/alpha', 'archived': False, 'license': {'spdx_id': 'MIT'}}})
    sources.append(dict(source_id='alpha-metadata', canonical_locator='https://example.invalid/alpha',
                        raw_file=metadata, sha256=hashlib.sha256((root / metadata).read_bytes()).hexdigest()))
    evidence.append(dict(evidence_id='metadata', source_id='alpha-metadata', local_path=metadata,
                         locator='GitHub repository metadata', line=None, evidence_type='data_point',
                         quote=json.dumps(dict(id=1, full_name='synthetic/alpha', archived=False, license_spdx_api='MIT'))))
    claims = [dict(claim_id='claim-alpha', claim='A synthetic example, not a factual certification.',
                   evidence_ids=['quote-alpha', 'metadata'], source_ids=['alpha', 'alpha-metadata'])]
    rows = dict(sources=sources, evidence=evidence, claims=claims)
    for name, values in rows.items():
        write_rows(root, name, values)
    return rows


# Every corrupt case requires its particular diagnostic, not merely a nonzero exit.
CORRUPTIONS = {
    'delete-capture': 'missing_file',
    'delete-derived': 'missing_file',
    'delete-evidence-table': 'missing_file',
    'delete-sources-table': 'missing_file',
    'delete-claims-table': 'missing_file',
    'alter-quote': 'quote_mismatch',
    'newline-crlf': 'derived_mismatch',
    'newline-insert': 'quote_mismatch',
    'newline-quote': 'quote_mismatch',
    'locator-zero': 'invalid_locator',
    'locator-negative': 'invalid_locator',
    'locator-malformed': 'invalid_locator',
    'locator-out-of-range': 'invalid_locator',
    'locator-reversed': 'invalid_locator',
    'locator-disagrees': 'invalid_locator',
    'locator-wrong-file': 'invalid_locator',
    'locator-bool': 'invalid_locator',
    'duplicate-source': 'duplicate_identifier',
    'duplicate-evidence': 'duplicate_identifier',
    'duplicate-claim': 'duplicate_identifier',
    'substitute-source': 'source_substitution',
    'substitute-file': 'source_substitution',
    'substitute-capture': 'hash_mismatch',
    'alter-capture': 'hash_mismatch',
    'unknown-source': 'missing_reference',
    'unknown-claim-evidence': 'missing_reference',
    'unknown-claim-source': 'missing_reference',
    'claim-source-mismatch': 'claim_source_mismatch',
    'empty-claim-evidence': 'invalid_claim_references',
    'duplicate-claim-reference': 'duplicate_reference',
    'path-traversal': 'unsafe_path',
    'absolute-path': 'unsafe_path',
    'invalid-metadata': 'data_point_mismatch',
    'invalid-jsonl': 'invalid_json',
    'invalid-utf8': 'invalid_utf8',
    'invalid-source-url': 'invalid_source_locator',
    'invalid-hash': 'invalid_hash',
}
CONTROLS = ('unchanged', 'multiline-quote', 'unreachable-url', 'json-reformat',
            'semantic-wrong-claim', 'crlf-capture', 'inline-excerpt')


def make_case(root: Path, name: str):
    rows = fixture(root)
    q = rows['evidence'][0]
    derived = root / q['local_path']
    source = rows['sources'][0]
    raw = root / source['raw_file']
    if name == 'delete-capture':
        raw.unlink()
    elif name == 'delete-derived':
        derived.unlink()
    elif name == 'alter-quote':
        q['quote'] = 'A quotation that never occurred.'
    elif name == 'newline-crlf':
        derived.write_bytes(derived.read_bytes().replace(b'\n', b'\r\n'))
    elif name == 'newline-insert':
        derived.write_bytes(b'\n' + derived.read_bytes())
    elif name == 'newline-quote':
        q.update(locator='README.md:L2-L3', quote='Exact offline quotation.\r\nSecond line.')
    elif name.startswith('locator-'):
        values = {
            'zero': ('README.md:L0', 0), 'negative': ('README.md:L-1', -1),
            'malformed': ('somewhere', 2), 'out-of-range': ('README.md:L999', 999),
            'reversed': ('README.md:L2-L1', 2), 'disagrees': ('README.md:L3', 2),
            'wrong-file': ('OTHER.md:L2', 2), 'bool': ('README.md:L1', True),
        }
        q['locator'], q['line'] = values[name.removeprefix('locator-')]
    elif name in ('duplicate-source', 'duplicate-evidence', 'duplicate-claim'):
        table = {'source': 'sources', 'evidence': 'evidence', 'claim': 'claims'}[name.removeprefix('duplicate-')]
        rows[table].append(deepcopy(rows[table][0]))
    elif name == 'substitute-source':
        q['source_id'] = 'beta'
    elif name == 'substitute-file':
        q['local_path'] = rows['evidence'][1]['local_path']
    elif name == 'substitute-capture':
        raw.write_bytes((root / rows['sources'][1]['raw_file']).read_bytes())
    elif name == 'alter-capture':
        raw.write_bytes(raw.read_bytes() + b' ')
    elif name == 'unknown-source':
        q['source_id'] = 'absent'
    elif name == 'unknown-claim-evidence':
        rows['claims'][0]['evidence_ids'] = ['absent']
    elif name == 'unknown-claim-source':
        rows['claims'][0]['source_ids'] = ['absent']
    elif name == 'claim-source-mismatch':
        rows['claims'][0]['source_ids'] = ['beta']
    elif name == 'empty-claim-evidence':
        rows['claims'][0]['evidence_ids'] = []
    elif name == 'duplicate-claim-reference':
        rows['claims'][0]['evidence_ids'].append('quote-alpha')
    elif name == 'path-traversal':
        q['local_path'] = '../outside.txt'
    elif name == 'absolute-path':
        q['local_path'] = '/outside.txt'
    elif name == 'invalid-metadata':
        value = json.loads(rows['evidence'][2]['quote'])
        value['archived'] = True
        rows['evidence'][2]['quote'] = json.dumps(value)
    elif name == 'invalid-source-url':
        source['canonical_locator'] = 'javascript:do-not-execute'
    elif name == 'invalid-hash':
        source['sha256'] = 'not-a-hash'
    elif name == 'multiline-quote':
        q.update(locator='README.md:L2-L3', quote='Exact offline quotation.\nSecond line.')
    elif name == 'unreachable-url':
        source['canonical_locator'] = 'https://offline.invalid/not-accessible'
    elif name == 'semantic-wrong-claim':
        rows['claims'][0]['claim'] = 'This valid quotation proves that the moon is made of cheese.'
    elif name == 'inline-excerpt':
        q['quote'] = 'offline quotation'
    elif name == 'crlf-capture':
        content = derived.read_bytes().replace(b'\n', b'\r\n')
        derived.write_bytes(content)
        blob = hashlib.sha1(b'blob ' + str(len(content)).encode() + b'\0' + content).hexdigest()
        write_json(raw, {'response': {'encoding': 'base64', 'content': base64.b64encode(content).decode(), 'sha': blob}})
        source.update(sha256=hashlib.sha256(raw.read_bytes()).hexdigest(), git_blob_sha=blob)
        q.update(locator='README.md:L2-L3', quote='Exact offline quotation.\r\nSecond line.')
    elif name not in ('unchanged', 'json-reformat', 'delete-evidence-table', 'delete-sources-table',
                      'delete-claims-table', 'invalid-jsonl', 'invalid-utf8'):
        raise ValueError(name)
    for table, values in rows.items():
        write_rows(root, table, values)
    if name in ('delete-evidence-table', 'delete-sources-table', 'delete-claims-table'):
        (root / (name.removeprefix('delete-').removesuffix('-table') + '.jsonl')).unlink()
    elif name == 'invalid-jsonl':
        (root / 'evidence.jsonl').write_bytes(b'{broken\n')
    elif name == 'invalid-utf8':
        (root / 'evidence.jsonl').write_bytes(b'\xff\n')
    elif name == 'json-reformat':
        path = root / 'claims.jsonl'
        path.write_text('\n'.join(json.dumps(x, separators=(',', ':')) for x in rows['claims']) + '\n', encoding='utf-8')


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path, help='New directory for the synthetic example')
    args = parser.parse_args()
    args.root.mkdir(parents=True, exist_ok=False)
    fixture(args.root)
