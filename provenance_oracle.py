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
}
WARNINGS = {'unbound-metadata', 'web-extract'}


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
                            raw_file=raw, sha256=hashlib.sha256(files[raw]).hexdigest()))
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
    elif recipe == 'web-extract':
        raw, local = 'raw/web/alpha.html', 'derived/web/alpha.txt'
        files[raw] = b'<p>Shared exact excerpt.</p>'
        files[local] = b'Shared exact excerpt.\n'
        sources[0].update(raw_file=raw, sha256=hashlib.sha256(files[raw]).hexdigest())
        evidence.update(local_path=local, locator='extracted text:L1', line=1)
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
        for recipe, expected in RECIPES.items():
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
