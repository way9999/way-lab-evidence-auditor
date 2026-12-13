"""Synthetic consumer-facing checks; no private corpus or third-party packages required."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

if __package__:
    from .fixtures import CONTROLS, CORRUPTIONS, fixture, make_case, write_json
    from .project import audit, verify_inputs
else:
    from fixtures import CONTROLS, CORRUPTIONS, fixture, make_case, write_json
    from project import audit, verify_inputs


def snapshot(root: Path) -> dict:
    return {(Path(folder) / name).relative_to(root).as_posix():
            hashlib.sha256((Path(folder) / name).read_bytes()).hexdigest()
            for folder, _, names in os.walk(root) for name in names}


def run_oracle(name: str, output: Path, shard: int, count: int) -> dict:
    """Disjoint shards retain every assertion and independent process state."""
    script = Path(__file__).with_name(name + '.py')
    process = subprocess.run([sys.executable, '-S', '-B', str(script), '--output', str(output),
                              '--shard', str(shard), str(count)], capture_output=True, timeout=40)
    output.with_suffix('.log').write_bytes(process.stdout + process.stderr)
    if process.returncode:
        raise RuntimeError(f'{name} exited {process.returncode}; see {output.with_suffix(".log")}')
    return json.loads((output / 'measurements.json').read_bytes())


def run(output: Path) -> dict:
    """Output must not exist; start independent work before the base consumer checks."""
    output.mkdir(parents=True, exist_ok=False)
    start = time.perf_counter()
    partitions = {'adversarial': 2, 'byte_oracle': 2, 'provenance_oracle': 8}
    with ThreadPoolExecutor(max_workers=sum(partitions.values())) as workers:
        jobs = {(name, shard): workers.submit(run_oracle, name, output / f'{name}-{shard}', shard, count)
                for name, count in partitions.items() for shard in range(count)}
        return _run(output, partitions, jobs, start)


def _run(output: Path, partitions: dict, jobs: dict, start: float) -> dict:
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
        result = subprocess.run([sys.executable, '-S', '-B', str(cli), 'audit', str(output / 'cases' / name)],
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
        result = subprocess.run([sys.executable, '-S', '-B', str(cli), 'verify-inputs', str(corpus), str(trusted)],
                                capture_output=True, text=True, timeout=5)
        (output / ('cli-manifest-' + name + '.log')).write_text(result.stdout + result.stderr, encoding='utf-8')
        try:
            report = json.loads(result.stdout)
            passed = result.returncode == expected_exit and report['ok'] == (expected_exit == 0)
        except ValueError:
            passed = False
        outcomes.append(dict(case='cli-manifest-' + name, passed=passed, exit_code=result.returncode))
    # Partition independent cases, not their assertions; each process owns its files.
    reports = {}
    for name, count in partitions.items():
        parts = [jobs[name, shard].result() for shard in range(count)]
        reports[name] = {key: sum(part[key] for part in parts) for key in ('controls', 'corruptions')}
        for key in ('checks', 'false_positives', 'missed_corruptions'):
            reports[name][key] = [item for part in parts for item in part[key]]
    independent, byte_oracle, provenance = (reports[name] for name in
                                           ('adversarial', 'byte_oracle', 'provenance_oracle'))
    outcomes.extend(dict(check, case='independent-' + check['case']) for check in independent['checks'])
    false_positives.extend('independent-' + name for name in independent['false_positives'])
    missed.extend('independent-' + name for name in independent['missed_corruptions'])
    controls = len(CONTROLS) + independent['controls']
    corruptions = len(CORRUPTIONS) + independent['corruptions']
    outcomes.extend(dict(check, case='byte-oracle-' + check['case']) for check in byte_oracle['checks'])
    false_positives.extend('byte-oracle-' + name for name in byte_oracle['false_positives'])
    missed.extend('byte-oracle-' + name for name in byte_oracle['missed_corruptions'])
    controls += byte_oracle['controls']
    corruptions += byte_oracle['corruptions']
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


@contextmanager
def temporary_results():
    """Clean independent fixture trees with bounded filesystem concurrency."""
    with tempfile.TemporaryDirectory(prefix='evidence-audit-check-') as directory:
        output = Path(directory) / 'results'
        try:
            yield output
        finally:
            if output.exists():
                children = list(output.iterdir())
                with ThreadPoolExecutor(max_workers=4) as workers:
                    futures = [workers.submit(shutil.rmtree, child) for child in children if child.is_dir()]
                    for future in futures:
                        future.result()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='New directory for independently stored cases and reports')
    args = parser.parse_args(argv)
    if args.output is None:
        with temporary_results() as output:
            report = run(output)
    else:
        report = run(args.output)
    print(json.dumps(report, indent=2))
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
