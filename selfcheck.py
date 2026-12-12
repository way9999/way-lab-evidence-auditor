"""Synthetic consumer-facing checks; no private corpus or third-party packages required."""
from __future__ import annotations

import argparse
import hashlib
import os
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

if __package__:
    from .adversarial import run as run_adversarial
    from .byte_oracle import run as run_byte_oracle
    from .provenance_oracle import run as run_provenance_oracle
    from .fixtures import CONTROLS, CORRUPTIONS, fixture, make_case, write_json
    from .project import audit, verify_inputs
else:
    from adversarial import run as run_adversarial
    from byte_oracle import run as run_byte_oracle
    from provenance_oracle import run as run_provenance_oracle
    from fixtures import CONTROLS, CORRUPTIONS, fixture, make_case, write_json
    from project import audit, verify_inputs


def snapshot(root: Path) -> dict:
    return {(Path(folder) / name).relative_to(root).as_posix():
            hashlib.sha256((Path(folder) / name).read_bytes()).hexdigest()
            for folder, _, names in os.walk(root) for name in names}


def run(output: Path) -> dict:
    """Output must not exist: neither fixtures nor prior measurements are overwritten."""
    output.mkdir(parents=True, exist_ok=False)
    start = time.perf_counter()
    false_positives, missed, outcomes = [], [], []
    for name in (*CONTROLS, *CORRUPTIONS):
        root = output / 'cases' / name
        make_case(root, name)
        before = snapshot(root)
        report = audit(root)
        unchanged = before == snapshot(root)
        write_json(output / (name + '.json'), report)
        expected = CORRUPTIONS.get(name)
        codes = report['issue_counts']
        if expected is None:
            if not report['ok'] or not report['complete']:
                false_positives.append(name)
            passed = report['ok'] and report['complete']
        else:
            passed = not report['ok'] and codes.get(expected, 0) > 0
            if not passed:
                missed.append(name)
        passed = passed and unchanged and report['truth_certified'] is False and report['network_accessed'] is False
        outcomes.append(dict(case=name, expected_code=expected, passed=passed, input_unchanged=unchanged))
    # Real CLI consumers: success JSON and failure JSON + exit status.
    cli = Path(__file__).with_name('project.py')
    for name, expected_exit in (('unchanged', 0), ('alter-quote', 1)):
        result = subprocess.run([sys.executable, str(cli), 'audit', str(output / 'cases' / name)],
                                capture_output=True, text=True, timeout=5)
        (output / ('cli-' + name + '.log')).write_text(result.stdout + result.stderr, encoding='utf-8')
        try:
            report = json.loads(result.stdout)
            passed = result.returncode == expected_exit and report['ok'] == (expected_exit == 0)
        except ValueError:
            passed = False
        outcomes.append(dict(case='cli-' + name, passed=passed, exit_code=result.returncode))
    # A trusted external manifest detects byte-only changes, including newline conversion.
    manifest = output / 'trusted-hashes.json'
    root = output / 'cases' / 'unchanged'
    write_json(manifest, snapshot(root))
    clean = verify_inputs(root, manifest)
    write_json(output / 'manifest-clean.json', clean)
    outcomes.append(dict(case='manifest-clean', passed=clean['ok']))
    changed = output / 'manifest-case'
    fixture(changed)
    manifest_changed = output / 'manifest-case-hashes.json'
    write_json(manifest_changed, snapshot(changed))
    path = changed / 'derived/projects/alpha/README.md'
    path.write_bytes(path.read_bytes().replace(b'\n', b'\r\n'))
    altered = verify_inputs(changed, manifest_changed)
    write_json(output / 'manifest-altered.json', altered)
    outcomes.append(dict(case='manifest-newline', passed=not altered['ok'] and any(x['code'] == 'hash_mismatch' for x in altered['issues'])))
    for name, corpus, trusted, expected_exit in (
            ('clean', root, manifest, 0), ('newline', changed, manifest_changed, 1)):
        result = subprocess.run([sys.executable, str(cli), 'verify-inputs', str(corpus), str(trusted)],
                                capture_output=True, text=True, timeout=5)
        (output / ('cli-manifest-' + name + '.log')).write_text(result.stdout + result.stderr, encoding='utf-8')
        try:
            report = json.loads(result.stdout)
            passed = result.returncode == expected_exit and report['ok'] == (expected_exit == 0)
        except ValueError:
            passed = False
        outcomes.append(dict(case='cli-manifest-' + name, passed=passed, exit_code=result.returncode))
    independent = run_adversarial(output / 'independent')
    outcomes.extend(dict(check, case='independent-' + check['case']) for check in independent['checks'])
    false_positives.extend('independent-' + name for name in independent['false_positives'])
    missed.extend('independent-' + name for name in independent['missed_corruptions'])
    controls = len(CONTROLS) + independent['controls']
    corruptions = len(CORRUPTIONS) + independent['corruptions']
    byte_oracle = run_byte_oracle(output / 'byte-oracle')
    outcomes.extend(dict(check, case='byte-oracle-' + check['case']) for check in byte_oracle['checks'])
    false_positives.extend('byte-oracle-' + name for name in byte_oracle['false_positives'])
    missed.extend('byte-oracle-' + name for name in byte_oracle['missed_corruptions'])
    controls += byte_oracle['controls']
    corruptions += byte_oracle['corruptions']
    provenance = run_provenance_oracle(output / 'provenance-oracle')
    outcomes.extend(dict(check, case='provenance-oracle-' + check['case']) for check in provenance['checks'])
    false_positives.extend('provenance-oracle-' + name for name in provenance['false_positives'])
    missed.extend('provenance-oracle-' + name for name in provenance['missed_corruptions'])
    controls += provenance['controls']
    corruptions += provenance['corruptions']
    result = dict(scope='synthetic provenance cases only; no demand or truth validation',
                  ok=all(x['passed'] for x in outcomes),
                  controls=controls, corruptions=corruptions,
                  false_positives=false_positives, missed_corruptions=missed,
                  false_positive_denominator=controls, missed_corruption_denominator=corruptions,
                  checks=outcomes, elapsed_seconds=time.perf_counter() - start)
    write_json(output / 'measurements.json', result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='New directory for independently stored cases and reports')
    args = parser.parse_args(argv)
    if args.output is None:
        with tempfile.TemporaryDirectory(prefix='evidence-audit-check-') as directory:
            report = run(Path(directory) / 'results')
    else:
        report = run(args.output)
    print(json.dumps(report, indent=2))
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
