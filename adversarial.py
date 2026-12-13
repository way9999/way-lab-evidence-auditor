"""Independent hostile-input oracle: no dependency on the main fixture generator."""
from __future__ import annotations

import base64
from contextlib import redirect_stderr, redirect_stdout
from functools import cache
import hashlib
import io
import json
import os
from pathlib import Path
import sys

if __package__:
    from .project import audit, verify_inputs
else:
    from project import audit, verify_inputs


CASES = {
    'pristine': None,
    'nul-source-path': 'unsafe_path',
    'nul-evidence-path': 'unsafe_path',
    'surrogate-path': 'unsafe_path',
    'oversized-start': 'invalid_locator',
    'oversized-end': 'invalid_locator',
    'aliased-blob-hash': 'blob_hash_mismatch',
    'nul-manifest-path': 'unsafe_path',
    'json-unicode-line-separator': None,
    'json-unicode-paragraph-separator': None,
    'jsonl-crlf': None,
    'metadata-registered': None,
    'metadata-unbound': 'provenance_unverified',
    'metadata-substitution': 'provenance_unverified',
    'metadata-hash-mismatch': 'hash_mismatch',
    'metadata-cross-source': 'source_substitution',
    'json-unicode-next-line': None,
    'multiline-full-lf': None,
    'multiline-full-crlf': None,
    'multiline-offset-lf': 'quote_mismatch',
    'multiline-offset-crlf': 'quote_mismatch',
    'url-port-text': 'invalid_source_locator',
    'url-port-negative': 'invalid_source_locator',
    'url-port-overflow': 'invalid_source_locator',
    'url-port-http': None,
    'url-port-zero': None,
    'url-port-max': None,
    'url-port-ipv6': None,
    'evidence-type-array': 'invalid_evidence_type',
    'evidence-type-object': 'invalid_evidence_type',
    'evidence-type-null': 'invalid_evidence_type',
    'evidence-type-number': 'invalid_evidence_type',
    'evidence-type-boolean': 'invalid_evidence_type',
    'evidence-type-blank': 'invalid_evidence_type',
    'evidence-type-missing': 'invalid_evidence_type',
    'evidence-type-unknown': 'unsupported_evidence_type',
}
CASES['json-nested-control'] = None
for slot in ('record', 'capture', 'manifest', 'quote'):
    for form in ('complete', 'truncated'):
        CASES[f'deep-{slot}-{form}'] = 'invalid_data_point' if slot == 'quote' else 'invalid_json'
for slot in ('source', 'evidence', 'claim', 'capture', 'projection', 'manifest', 'escaped', 'nested', 'identical'):
    CASES['duplicate-' + slot] = 'invalid_data_point' if slot == 'projection' else 'invalid_json'
CASES['duplicate-sibling-control'] = None
WARNING_CASES = {'metadata-unbound', 'metadata-substitution', 'evidence-type-unknown'}

TEXT_SEPARATORS = {'u2028': '\u2028', 'u2029': '\u2029', 'nel': '\u0085',
                   'vtab': '\v', 'formfeed': '\f', 'fs': '\x1c', 'gs': '\x1d', 'rs': '\x1e', 'cr': '\r'}
for suffix in TEXT_SEPARATORS:
    CASES['text-' + suffix] = None
    CASES['inline-' + suffix] = None
    CASES['wrong-line-' + suffix] = 'quote_mismatch'
LINE_ENDINGS = {
    'final-no-newline': (b'Header\nIndependent quote.', 2, 'Independent quote.', None),
    'final-with-newline': (b'Header\nIndependent quote.\n', 2, 'Independent quote.\n', None),
    'trailing-phantom': (b'Header\nIndependent quote.\n', 3, 'Independent quote.', 'invalid_locator'),
    'empty-document': (b'', 1, 'Independent quote.', 'invalid_locator'),
    'empty-line': (b'Header\n\nTail', 2, '\n', None),
    'lone-cr-no-lf': (b'Header\rIndependent quote.', 1, 'Header\rIndependent quote.', None),
    'lone-cr-second-line': (b'Header\rIndependent quote.', 2, 'Independent quote.', 'invalid_locator'),
}
CASES.update({name: values[3] for name, values in LINE_ENDINGS.items()})

URL_CONTROLS = {
    'leading-nul': '\0https://example.invalid/oracle',
    'leading-soh': '\x01https://example.invalid/oracle',
    'leading-del': '\x7fhttps://example.invalid/oracle',
    'path-soh': 'https://example.invalid/a\x01b',
    'path-del': 'https://example.invalid/a\x7fb',
    'path-tab': 'https://example.invalid/a\tb',
    'path-lf': 'https://example.invalid/a\nb',
    'path-cr': 'https://example.invalid/a\rb',
    'encoded': 'https://example.invalid/a%00%01%7f%09%0A%0db',
}
CASES.update(('url-control-' + name, None if name == 'encoded' else 'invalid_source_locator')
             for name in URL_CONTROLS)

URL_SYNTAX = {
    'backslash-host': ('https://example.invalid\\@other.invalid/a', False),
    'backslash-path': ('https://example.invalid/a\\b', False),
    'percent-bare': ('https://example.invalid/a%', False),
    'percent-short': ('https://example.invalid/a%0', False),
    'percent-nonhex': ('https://example.invalid/a%GG', False),
    'percent-query': ('https://example.invalid/a?q=%0Z', False),
    'percent-fragment': ('https://example.invalid/a#%Z0', False),
    'encoded': ('https://example.invalid/a%5Cb%25?q=%00#%7f', True),
}
for component, template in (('host', 'https://a{}b.invalid/'), ('path', 'https://example.invalid/a{}b'),
                            ('query', 'https://example.invalid/?q=a{}b'), ('fragment', 'https://example.invalid/#a{}b')):
    for name, character in (('pipe', '|'), ('caret', '^'), ('backtick', '`'), ('angle', '<'),
                            ('brace', '{'), ('bracket', '['), ('quote', '"')):
        URL_SYNTAX[component + '-' + name] = (template.format(character), False)
URL_SYNTAX['component-delimiters'] = ("https://user:password@example.invalid:443/a:@!$&'()*+,;=-._~?q=a/b?c#d/e?f", True)
URL_SYNTAX['encoded-reserved'] = ('https://example.invalid/a%7Cb%5B%5D?q=%22#%7B%7D', True)
URL_SYNTAX['encoded-unicode'] = ('https://example.invalid/%C3%A9', True)
URL_SYNTAX['raw-unicode'] = ('https://example.invalid/\u00e9', False)
URL_SYNTAX.update({
    'ipv6-compressed': ('https://[2001:db8::1]:443/a', True),
    'ipv6-full': ('https://[2001:db8:0:0:0:0:0:1]/a', True),
    'ipv6-mapped': ('https://[::ffff:192.0.2.1]/a', True),
    'future-basic': ('https://[v1.example]/a', True),
    'future-colon': ('https://[vF.foo:bar]:80/a', True),
    'future-uppercase': ('https://[V1.example]/a', True),
    'future-delimiters': ("https://[v1.!$&'()*+,;=:_~]/a", True),
    'ipv6-zone-raw': ('https://[fe80::1%eth0]/a', False),
    'ipv6-zone-encoded': ('https://[fe80::1%25eth0]/a', False),
    'ipv6-percent-bare': ('https://[fe80::1%]/a', False),
    'ipv6-percent-short': ('https://[fe80::1%0]/a', False),
    'ipv6-percent-invalid': ('https://[fe80::1%GG]/a', False),
    'ipv6-invalid': ('https://[2001:db8:::1]/a', False),
    'future-empty-version': ('https://[v.example]/a', False),
    'future-empty-address': ('https://[v1.]/a', False),
    'future-percent': ('https://[v1.a%20b]/a', False),
    'future-at': ('https://[v1.a@b]/a', False),
    'double-userinfo': ('https://user@other@example.invalid/a', False),
    'port-leading-zeros': ('https://example.invalid:' + '0' * 5000 + '443/a', True),
    'port-long-overflow': ('https://example.invalid:' + '9' * 5000 + '/a', False),
})
CASES.update(('url-syntax-' + name, None if valid else 'invalid_source_locator')
             for name, (_, valid) in URL_SYNTAX.items())
for slot in ('source', 'evidence', 'claim', 'capture', 'manifest', 'projection', 'metadata'):
    for token in ('NaN', 'Infinity', '-Infinity'):
        CASES[f'constant-{slot}-{token}'] = 'invalid_data_point' if slot == 'projection' else 'invalid_json'
NUMBER_CASES = {
    'rounded-integer': ('9007199254740992.0', '9007199254740993.0', False),
    'rounded-fraction': ('1.00000000000000001', '1.00000000000000002', False),
    'overflow': ('1e400', '2e400', False),
    'exact-large': ('9007199254740993.0', '9007199254740993.0', True),
    'exact-fraction': ('1.00000000000000001', '1.00000000000000001', True),
    'equivalent-exponent': ('1e400', '10e399', True),
    'integer-vs-decimal': ('17', '17.0', False),
    'boolean-vs-integer': ('false', '0', False),
}
NUMBER_CASES.update({
    'nested-bool': ('[1]', '[true]', False),
    'nested-decimal': ('{"n":1}', '{"n":1.0}', False),
    'nested-equal': ('{"n":[1.00,false]}', '{"n":[1e0,false]}', True),
    'nested-key-missing': ('{"n":1}', '{"m":1}', False),
    'nested-list-length': ('[1,2]', '[1]', False),
    'nested-order': ('[1,2]', '[2,1]', False),
    'nested-object-order': ('{"a":1,"b":[false]}', '{"b":[false],"a":1}', True),
})
CASES.update(('number-' + name, None if valid else 'data_point_mismatch')
             for name, (_, _, valid) in NUMBER_CASES.items())
CASES['constant-string-control'] = None
FRAMING = {'vtab': '\v', 'formfeed': '\f', 'nel': '\x85', 'nbsp': '\xa0',
           'u2028': '\u2028', 'u2029': '\u2029', 'ascii': ' \t\r'}
for table in ('sources', 'evidence', 'claims'):
    for name in FRAMING:
        CASES[f'framing-{table}-{name}'] = None if name == 'ascii' else 'invalid_json'
ALIASES = {'dot': './raw/projects/oracle/metadata.json',
           'interior-dot': 'raw/projects/./oracle/metadata.json',
           'double-slash': 'raw//projects/oracle/metadata.json'}
CASES.update(('metadata-alias-' + name, None) for name in ALIASES)
LOCAL_MANIFESTS = {'local-manifest-valid': None, 'local-manifest-empty-file': 'invalid_json',
                   'local-manifest-directory': 'invalid_manifest',
                   'local-manifest-nonempty-directory': 'invalid_manifest'}
CASES.update(LOCAL_MANIFESTS)


def build(root: Path, case: str):
    root.mkdir(parents=True, exist_ok=False)
    content = b'Header\nIndependent quote.\n'
    if case.startswith('multiline-'):
        content = b'Header\nPrefix Independent quote.\nFinal line.\n'
        if case.endswith('crlf'):
            content = content.replace(b'\n', b'\r\n')
    elif case.startswith(('text-', 'inline-', 'wrong-line-')):
        suffix = case.removeprefix('wrong-line-' if case.startswith('wrong-line-') else case.split('-')[0] + '-')
        content = ('Header\nPrefix' + TEXT_SEPARATORS[suffix] + 'Independent quote.\nTail\n').encode('utf-8')
    elif case in LINE_ENDINGS:
        content = LINE_ENDINGS[case][0]
    raw = 'raw/projects/oracle/readme.json'
    local = 'derived/projects/oracle/README.md'
    capture = json.dumps({'response': {'encoding': 'base64', 'content': base64.b64encode(content).decode()}}).encode()
    for name, data in ((raw, capture), (local, content)):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    blob = hashlib.sha1(b'blob ' + str(len(content)).encode() + b'\0' + content).hexdigest()
    source = dict(source_id='oracle', canonical_locator='https://example.invalid/oracle', raw_file=raw,
                  sha256=hashlib.sha256(capture).hexdigest(), git_blob_sha=blob)
    evidence = dict(evidence_id='quote', source_id='oracle', evidence_type='direct_quote', local_path=local,
                    locator='README.md:L2', line=2, quote='Independent quote.')
    sources, quotes = [source], [evidence]
    claim = dict(claim_id='claim', evidence_ids=['quote'], source_ids=['oracle'])
    nested = ('[' * 20000 + ('0' + ']' * 20000 if case.endswith('-complete') else '')) if case.startswith('deep-') else None
    if case == 'json-nested-control':
        source['extra'] = json.loads('[' * 32 + '0' + ']' * 32)
    elif case.startswith('deep-capture-'):
        capture = nested.encode('utf-8')
        (root / raw).write_bytes(capture)
        source['sha256'] = hashlib.sha256(capture).hexdigest()
    if case == 'duplicate-capture':
        capture = capture.replace(b'"encoding": "base64"', b'"encoding":"unsupported","encoding":"base64"')
        (root / raw).write_bytes(capture)
        source['sha256'] = hashlib.sha256(capture).hexdigest()
    if case.startswith('constant-capture-'):
        token = case.removeprefix('constant-capture-')
        capture = b'{"extra":' + token.encode() + b',' + capture[1:]
        (root / raw).write_bytes(capture)
        source['sha256'] = hashlib.sha256(capture).hexdigest()
    if case.startswith(('text-', 'inline-', 'wrong-line-')):
        if case.startswith('text-'):
            evidence['quote'] = 'Prefix' + TEXT_SEPARATORS[case.removeprefix('text-')] + 'Independent quote.'
        elif case.startswith('inline-'):
            # Bare CR is ordinary content, even for an excerpt beginning within an LF line.
            evidence['quote'] = TEXT_SEPARATORS[case.removeprefix('inline-')] + 'Independent quote.'
        else:
            evidence.update(line=3, locator='README.md:L3')
    elif case in LINE_ENDINGS:
        _, line, quote, _ = LINE_ENDINGS[case]
        evidence.update(line=line, locator=f'README.md:L{line}', quote=quote)
    if case.startswith('multiline-'):
        newline = '\r\n' if case.endswith('crlf') else '\n'
        prefix = 'Prefix ' if case.startswith('multiline-full-') else ''
        evidence.update(locator='README.md:L2-L3', quote=prefix + 'Independent quote.' + newline + 'Final line.')
    elif case.startswith('url-port-'):
        endpoint = {'text': 'example.invalid:not-a-port', 'negative': 'example.invalid:-1',
                    'overflow': 'example.invalid:65536', 'http': 'example.invalid:80',
                    'zero': 'example.invalid:0', 'max': 'example.invalid:65535',
                    'ipv6': '[2001:db8::1]:443'}[case.removeprefix('url-port-')]
        source['canonical_locator'] = 'https://' + endpoint + '/oracle'
    elif case.startswith('url-control-'):
        source['canonical_locator'] = URL_CONTROLS[case.removeprefix('url-control-')]
    elif case.startswith('url-syntax-'):
        source['canonical_locator'] = URL_SYNTAX[case.removeprefix('url-syntax-')][0]
    if case.startswith('evidence-type-'):
        value = {'array': [], 'object': {}, 'null': None, 'number': 1, 'boolean': True,
                 'blank': ' ', 'missing': None, 'unknown': 'unrecognized-kind'}[case.removeprefix('evidence-type-')]
        evidence['evidence_type'] = value
        if case == 'evidence-type-missing':
            del evidence['evidence_type']
    if case == 'nul-source-path':
        source['raw_file'] = 'raw/invalid\0.json'
    elif case == 'nul-evidence-path':
        evidence['local_path'] = 'derived/invalid\0.md'
    elif case == 'surrogate-path':
        evidence['local_path'] = 'derived/invalid\ud800.md'
    elif case == 'oversized-start':
        evidence['locator'] = 'README.md:L' + '9' * 5000
    elif case == 'oversized-end':
        evidence['locator'] = 'README.md:L2-L' + '9' * 5000
    elif case == 'aliased-blob-hash':
        sources.append(dict(source, source_id='alias', git_blob_sha='0' * 40))
        quotes.append(dict(evidence, evidence_id='alias-quote', source_id='alias'))
        claim.update(evidence_ids=['quote', 'alias-quote'], source_ids=['oracle', 'alias'])
    elif case.startswith('json-unicode-'):
        separator = {'json-unicode-line-separator': '\u2028', 'json-unicode-paragraph-separator': '\u2029',
                     'json-unicode-next-line': '\u0085'}[case]
        source['source_id'] += separator + 'source'
        evidence.update(evidence_id='quote' + separator + 'evidence', source_id=source['source_id'])
        claim.update(claim_id='claim' + separator + 'id', claim='Text' + separator + 'inside JSON',
                     evidence_ids=[evidence['evidence_id']], source_ids=[source['source_id']])
    elif case.startswith(('metadata-', 'deep-quote-', 'number-', 'constant-projection-', 'constant-metadata-')) or case == 'duplicate-projection':
        local = 'raw/projects/oracle/metadata.json'
        metadata = dict(id=17, full_name='synthetic/oracle', archived=False, license={'spdx_id': 'MIT'})
        path = root / local
        path.write_text(json.dumps({'response': metadata}), encoding='utf-8')
        registered = (case in ('metadata-registered', 'metadata-hash-mismatch', 'duplicate-projection')
                      or case.startswith(('metadata-alias-', 'deep-quote-', 'number-', 'constant-projection-', 'constant-metadata-')))
        if registered:
            sources.append(dict(source_id='metadata-source', canonical_locator='https://example.invalid/oracle',
                                raw_file=local, sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
        if case in ('metadata-substitution', 'metadata-hash-mismatch'):
            metadata.update(id=99, full_name='synthetic/unrelated', archived=True)
            path.write_text(json.dumps({'response': metadata}), encoding='utf-8')
        quotes.append(dict(evidence_id='metadata', source_id='metadata-source' if registered else 'oracle',
                           evidence_type='data_point', local_path=local, locator='GitHub repository metadata',
                           line=None, quote=json.dumps(dict(id=metadata['id'], full_name=metadata['full_name'],
                                                           archived=metadata['archived'], license_spdx_api='MIT'))))
        if case.startswith('metadata-alias-'):
            quotes[-1]['local_path'] = ALIASES[case.removeprefix('metadata-alias-')]
        claim['evidence_ids'].append('metadata')
        if registered:
            claim['source_ids'].append('metadata-source')
        if case.startswith('deep-quote-'):
            quotes[-1]['quote'] = nested
        if case == 'duplicate-projection':
            quotes[-1]['quote'] = quotes[-1]['quote'].replace('"id": 17', '"id":99,"id":17')
        if case.startswith(('number-', 'constant-projection-', 'constant-metadata-')):
            if case.startswith('number-'):
                left, right, _ = NUMBER_CASES[case.removeprefix('number-')]
            else:
                right = case.split('-', 2)[2]
                left = right if case.startswith('constant-metadata-') else '17'
            path.write_text(json.dumps({'response': metadata}).replace('"id": 17', '"id": ' + left), encoding='utf-8')
            sources[-1]['sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
            quotes[-1]['quote'] = quotes[-1]['quote'].replace('"id": 17', '"id": ' + right)
        if case == 'metadata-cross-source':
            other = root / 'raw/projects/unrelated/metadata.json'
            other.parent.mkdir(parents=True)
            other.write_bytes(path.read_bytes())
            quotes[-1]['local_path'] = 'raw/projects/unrelated/metadata.json'
    elif case not in ('pristine', 'nul-manifest-path', 'jsonl-crlf', 'json-nested-control') and case not in LINE_ENDINGS and case not in LOCAL_MANIFESTS and not case.startswith(('multiline-', 'url-port-', 'url-control-', 'url-syntax-', 'evidence-type-', 'text-', 'inline-', 'wrong-line-', 'deep-', 'duplicate-', 'constant-', 'framing-')):
        raise ValueError(case)
    for name, rows in (('sources', sources), ('evidence', quotes), ('claims', [claim])):
        newline = '\r\n' if case == 'jsonl-crlf' else '\n'
        (root / (name + '.jsonl')).write_bytes(''.join(
            json.dumps(row, ensure_ascii=not case.startswith('json-unicode-')) + newline for row in rows).encode('utf-8'))
    if case in LOCAL_MANIFESTS:
        manifest = root / 'input_hashes.json'
        if case.endswith('directory'):
            manifest.mkdir()
            if case == 'local-manifest-nonempty-directory':
                (manifest / 'entry.json').write_bytes(b'{}')
        else:
            manifest.write_bytes(json.dumps({raw: source['sha256']}).encode() if case == 'local-manifest-valid' else b'')
    if case.startswith('framing-'):
        _, table, name = case.split('-', 2)
        with (root / (table + '.jsonl')).open('ab') as stream:
            stream.write(FRAMING[name].encode('utf-8') + b'\n')
    if case == 'nul-manifest-path':
        (root / 'input_hashes.json').write_text(json.dumps({'invalid\0': '0' * 64}), encoding='utf-8')
    elif case.startswith('deep-manifest-'):
        (root / 'input_hashes.json').write_text(nested, encoding='utf-8')
    elif case.startswith('deep-record-'):
        (root / 'claims.jsonl').write_text(nested, encoding='utf-8')
    if case in ('duplicate-source', 'duplicate-escaped', 'duplicate-identical'):
        path = root / 'sources.jsonl'
        member = '"source_\\u0069d"' if case == 'duplicate-escaped' else '"source_id"'
        first = 'oracle' if case == 'duplicate-identical' else 'other'
        path.write_text(path.read_text(encoding='utf-8').replace(
            '"source_id": "oracle"', '"source_id":"' + first + '",' + member + ':"oracle"'), encoding='utf-8')
    elif case == 'duplicate-evidence':
        path = root / 'evidence.jsonl'
        path.write_text(path.read_text(encoding='utf-8').replace(
            '"evidence_id": "quote"', '"evidence_id":"other","evidence_id":"quote"'), encoding='utf-8')
    elif case in ('duplicate-claim', 'duplicate-nested', 'duplicate-sibling-control'):
        path = root / 'claims.jsonl'
        text = path.read_text(encoding='utf-8')
        if case == 'duplicate-claim':
            text = text.replace('"evidence_ids": ["quote"]', '"evidence_ids":["missing"],"evidence_ids":["quote"]')
        else:
            extra = '{"flag":false,"flag":true}' if case == 'duplicate-nested' else '{"a":{"id":1},"b":{"id":2}}'
            text = text.rstrip()[:-1] + ',"extra":' + extra + '}\n'
        path.write_text(text, encoding='utf-8')
    elif case == 'duplicate-manifest':
        (root / 'input_hashes.json').write_text(
            json.dumps({raw: '0' * 64})[:-1] + ',' + json.dumps(raw) + ':' + json.dumps(source['sha256']) + '}',
            encoding='utf-8')
    if case == 'constant-string-control':
        path = root / 'claims.jsonl'
        text = path.read_text(encoding='utf-8').rstrip()
        path.write_text(text[:-1] + ',"extra":"NaN Infinity -Infinity"}\n', encoding='utf-8')
    elif case.startswith(('constant-source-', 'constant-evidence-', 'constant-claim-')):
        _, slot, token = case.split('-', 2)
        path = root / ({'source': 'sources', 'evidence': 'evidence', 'claim': 'claims'}[slot] + '.jsonl')
        text = path.read_text(encoding='utf-8').rstrip()
        path.write_text(text[:-1] + ',"extra":' + token + '}\n', encoding='utf-8')
    elif case.startswith('constant-manifest-'):
        (root / 'input_hashes.json').write_text(
            json.dumps({raw: source['sha256']})[:-1] + ',"extra":' + case.removeprefix('constant-manifest-') + '}',
            encoding='utf-8')


def snapshot(root: Path):
    return {(Path(folder) / name).relative_to(root).as_posix():
            hashlib.sha256((Path(folder) / name).read_bytes()).hexdigest()
            for folder, _, names in os.walk(root) for name in names}


def matches(report: dict, case: str, expected: str | None) -> bool:
    if report['truth_certified'] is not False or report['network_accessed'] is not False:
        return False
    if expected is None:
        return report['ok'] and report['complete']
    return (report['ok'] == (case in WARNING_CASES) and not report['complete']
            and report['issue_counts'].get(expected, 0) > 0)


@cache
def _entry_code(cli: Path):
    # One immutable release script per run; execute it in a fresh namespace for each case.
    return compile(cli.read_bytes(), str(cli), 'exec')


def invoke_cli(cli: Path, *arguments: str):
    """Exercise the script entry point without one interpreter startup per case."""
    stdout, stderr = io.StringIO(), io.StringIO()
    previous = sys.argv
    try:
        sys.argv = [str(cli), *map(str, arguments)]
        with redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                exec(_entry_code(cli), {'__name__': '__main__', '__file__': str(cli), '__package__': None,
                                        '__cached__': None, '__spec__': None})
            except SystemExit as exit:
                code = exit.code
            else:
                code = 0
    finally:
        sys.argv = previous
    return code, stdout.getvalue(), stderr.getvalue()


def run(output: Path, shard: tuple[int, int] = (0, 1)) -> dict:
    output.mkdir(parents=True, exist_ok=False)
    outcomes, false_positives, missed = [], [], []
    cli = Path(__file__).with_name('project.py')
    selected = {case: expected for index, (case, expected) in enumerate(CASES.items())
                if index % shard[1] == shard[0]}
    for case, expected in selected.items():
        root = output / case
        build(root, case)
        before = snapshot(root)
        recursion_limit = sys.getrecursionlimit()
        outcome = dict(case=case, expected_code=expected)
        try:
            report = audit(root)
            valid = matches(report, case, expected)
            outcome['api_passed'] = valid
            (output / (case + '.json')).write_text(json.dumps(report, indent=2), encoding='utf-8')
        except Exception as error:
            outcome.update(api_passed=False, exception=type(error).__name__, detail=str(error))
        code, stdout, stderr = invoke_cli(cli, 'audit', root)
        outcome['cli_transport'] = 'in-process script entry point'
        (output / (case + '.log')).write_text(stdout + stderr, encoding='utf-8')
        try:
            report = json.loads(stdout)
            outcome['cli_passed'] = code == (0 if expected is None or case in WARNING_CASES else 1) and matches(report, case, expected)
        except ValueError:
            outcome['cli_passed'] = False
        if case in ('nul-manifest-path', 'duplicate-manifest') or case in LOCAL_MANIFESTS or case.startswith(('deep-manifest-', 'constant-manifest-')):
            manifest_expected = expected if case == 'nul-manifest-path' else 'invalid_manifest'
            try:
                report = verify_inputs(root, root / 'input_hashes.json')
                outcome['manifest_api_passed'] = (report['ok'] if expected is None else
                    not report['ok'] and any(x['code'] == manifest_expected for x in report['issues']))
            except Exception as error:
                outcome.update(manifest_api_passed=False, manifest_exception=type(error).__name__)
            code, stdout, stderr = invoke_cli(cli, 'verify-inputs', root, root / 'input_hashes.json')
            (output / (case + '-manifest-cli.log')).write_text(stdout + stderr, encoding='utf-8')
            try:
                report = json.loads(stdout)
                outcome['manifest_cli_passed'] = (code == 0 and report['ok'] if expected is None else
                    code == 1 and any(x['code'] == manifest_expected for x in report['issues']))
            except ValueError:
                outcome['manifest_cli_passed'] = False
        outcome['recursion_limit_passed'] = sys.getrecursionlimit() == recursion_limit
        outcome['input_unchanged'] = before == snapshot(root)
        if case in LOCAL_MANIFESTS and case.endswith('directory'):
            outcome['input_unchanged'] = outcome['input_unchanged'] and (root / 'input_hashes.json').is_dir()
        outcome['passed'] = all(value for key, value in outcome.items() if key.endswith('_passed')) and outcome['input_unchanged']
        if not outcome['passed']:
            (false_positives if expected is None else missed).append(case)
        outcomes.append(outcome)
    result = dict(scope='independent synthetic hostile-input oracle; not real-corpus accuracy',
                  ok=all(x['passed'] for x in outcomes), controls=sum(code is None for code in selected.values()),
                  corruptions=sum(code is not None for code in selected.values()),
                  false_positives=false_positives, missed_corruptions=missed, checks=outcomes)
    (output / 'measurements.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    return result


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--shard', type=int, nargs=2, default=(0, 1), metavar=('INDEX', 'COUNT'))
    args = parser.parse_args()
    if not 0 <= args.shard[0] < args.shard[1]:
        parser.error('require 0 <= shard index < count')
    result = run(args.output, tuple(args.shard))
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['ok'] else 1)
