"""Seeded byte-offset quotation oracle, independent of capture/quote implementation."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import random

if __package__:
    from .adversarial import invoke_cli, snapshot
    from .project import audit
else:
    from adversarial import invoke_cli, snapshot
    from project import audit

SEED = 25132026


def accepts(content: bytes, quote: bytes, line: int, end: int) -> bool:
    """Enumerate physical LF starts and candidate UTF-8 byte positions."""
    starts = [0] if content else []
    starts.extend(i + 1 for i, byte in enumerate(content) if byte == 10 and i + 1 < len(content))
    if not quote or not 1 <= line <= end <= len(starts):
        return False
    first = starts[line - 1]
    next_line = starts[line] if line < len(starts) else len(content)
    stop = starts[end] if end < len(starts) else len(content)
    candidates = (first,) if 10 in quote else range(first, next_line)
    return any(pos + len(quote) <= stop and content[pos:pos + len(quote)] == quote for pos in candidates)


def cases():
    rng = random.Random(SEED)
    separators = ('\u2028', '\u2029', '\r', '\v', '\x85', 'é😀')
    for index in range(12):
        token = ''.join(rng.choice('abcXYZ012') for _ in range(11))
        newline = '\r\n' if index % 2 else '\n'
        middle = 'Prefix-' + token + separators[index % len(separators)] + '-END'
        tail = 'Tail-' + token
        content = ('Header' + newline + middle + newline + tail + (newline if index % 3 else '')).encode('utf-8')
        # The paired corruption keeps bytes/registered hashes identical: only the locator/quote changes.
        quote = middle + newline + tail if index % 3 == 0 else middle[7:]
        end = 3 if index % 3 == 0 else 2
        for variant, text, line, last in (
                ('exact', quote, 2, end),
                ('absent', 'ABSENT-' + token, 2, end),
                ('displaced', quote, 3, 3),
                ('offset-multiline', middle[7:] + newline + tail, 2, 3)):
            quoted = text.encode('utf-8')
            yield dict(name=f'{index:02d}-{variant}', content=content, quote=text, line=line, end=last,
                       valid=accepts(content, quoted, line, last))


def build(root: Path, case: dict):
    root.mkdir(parents=True, exist_ok=False)
    content = case['content']
    raw = 'raw/projects/bytes/readme.json'
    local = 'derived/projects/bytes/README.md'
    capture = json.dumps(dict(response=dict(encoding='base64', content=base64.b64encode(content).decode()))).encode()
    files = {raw: capture, local: content}
    rows = {
        'sources': dict(source_id='bytes', canonical_locator='https://example.invalid/bytes', raw_file=raw,
                        sha256=hashlib.sha256(capture).hexdigest()),
        'evidence': dict(evidence_id='quote', source_id='bytes', evidence_type='direct_quote', local_path=local,
                         locator=f"README.md:L{case['line']}-L{case['end']}", line=case['line'], quote=case['quote']),
        'claims': dict(claim_id='claim', evidence_ids=['quote'], source_ids=['bytes']),
    }
    files.update((name + '.jsonl', (json.dumps(row, ensure_ascii=True) + '\n').encode()) for name, row in rows.items())
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def matches(report, valid):
    return (report['truth_certified'] is False and report['network_accessed'] is False
            and report['ok'] == valid and report['complete'] == valid
            and (valid or report['issue_counts'].get('quote_mismatch') == 1))


def run(output: Path, shard: tuple[int, int] = (0, 1)) -> dict:
    output.mkdir(parents=True, exist_ok=False)
    outcomes, false_positives, missed = [], [], []
    cli = Path(__file__).with_name('project.py')
    for index, case in enumerate(cases()):
        if index % shard[1] != shard[0]:
            continue
        root = output / 'cases' / case['name']
        build(root, case)
        before = snapshot(root)
        report = audit(root)
        code, stdout, stderr = invoke_cli(cli, 'audit', root)
        (output / (case['name'] + '.log')).write_text(stdout + stderr, encoding='utf-8')
        cli_report = json.loads(stdout)
        unchanged = before == snapshot(root)
        passed = (matches(report, case['valid']) and matches(cli_report, case['valid'])
                  and code == (0 if case['valid'] else 1) and report == cli_report and unchanged)
        if not passed:
            (false_positives if case['valid'] else missed).append(case['name'])
        outcomes.append(dict(case=case['name'], expected_valid=case['valid'], passed=passed,
                             input_unchanged=unchanged, api_report=report,
                             cli_transport='in-process script entry point', cli_exit=code))
    result = dict(scope='seeded synthetic UTF-8 byte-offset oracle only; not truth, demand or real accuracy',
                  seed=SEED, ok=all(row['passed'] for row in outcomes),
                  controls=sum(row['expected_valid'] for row in outcomes),
                  corruptions=sum(not row['expected_valid'] for row in outcomes),
                  false_positives=false_positives, missed_corruptions=missed, checks=outcomes)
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
    print(json.dumps({key: value for key, value in result.items() if key != 'checks'}, indent=2))
    raise SystemExit(0 if result['ok'] else 1)
