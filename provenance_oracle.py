"""Independent capture-binding corpus; identical excerpts do not establish provenance."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import random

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
                  'evidence.jsonl': encode(evidence), 'claims.jsonl': encode(claim)})
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    # A baseline outside ROOT is authoritative only for this deliberately rewritten case.
    return {name: hashlib.sha256(data).hexdigest() for name, data in baseline.items()}


def matches(report, expected, warning):
    return (report['truth_certified'] is False and report['network_accessed'] is False
            and report['ok'] == (expected is None or warning)
            and report['complete'] == (expected is None)
            and (expected is None or report['issue_counts'].get(expected, 0) > 0))


def run(output: Path):
    output.mkdir(parents=True, exist_ok=False)
    rng = random.Random(SEED)
    outcomes, false_positives, missed = [], [], []
    for group in range(3):
        token = ''.join(rng.choice('abcXYZ019') for _ in range(16))
        recipes = {**RECIPES, **CAPTURE_RECIPES, **WEB_RECIPES, **METADATA_RECIPES} if group == 0 else RECIPES
        for recipe, expected in recipes.items():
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
    result = run(parser.parse_args().output)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['ok'] else 1)
