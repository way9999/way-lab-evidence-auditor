"""Offline structural evidence audit. No network, execution of inputs, or truth certification."""
from __future__ import annotations

import argparse
import base64
import binascii
from collections import Counter
from decimal import Decimal, InvalidOperation
import hashlib
from ipaddress import IPv6Address
import json
from pathlib import Path, PurePosixPath
import re


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    """Reject ambiguous members, including names equal after JSON escape decoding."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON object member')
        result[key] = value
    return result


def _reject_constant(token: str):
    raise ValueError('Non-JSON numeric constant: ' + token)


def _decimal(token: str) -> Decimal:
    try:
        return Decimal(token)
    except InvalidOperation as error:
        raise ValueError('JSON decimal exceeds supported exponent range') from error


def _json_loads(data):
    # Preserve decimal values without binary rounding; keep integers and booleans distinct.
    return json.loads(data, object_pairs_hook=_unique_object,
                      parse_constant=_reject_constant, parse_float=_decimal)

def _json_equal(left, right) -> bool:
    """Compare JSON recursively without bool/int or integer/decimal coercion."""
    pending = [(left, right)]
    while pending:
        left, right = pending.pop()
        if type(left) is not type(right):
            return False
        if isinstance(left, dict):
            if left.keys() != right.keys():
                return False
            pending.extend((value, right[key]) for key, value in left.items())
        elif isinstance(left, list):
            if len(left) != len(right):
                return False
            pending.extend(zip(left, right))
        elif left != right:
            return False
    return True


_URI_CHAR = r"[A-Za-z0-9._~!$&'()*+,;=-]"
_URI_ATOM = rf"(?:{_URI_CHAR}|%[0-9A-Fa-f]{{2}})"


def _valid_locator(locator) -> bool:
    if not isinstance(locator, str) or any(c <= ' ' or c >= '\x7f' for c in locator):
        return False
    uri = re.fullmatch(r'(?i:https?)://([^/?#]*)([^?#]*)(?:\?([^#]*))?(?:#(.*))?', locator)
    if uri is None:
        return False
    authority, path, query, fragment = uri.groups()
    endpoint = re.fullmatch(
        rf'(?:((?:{_URI_ATOM}|:)*)@)?(\[[^\[\]]+\]|{_URI_ATOM}+)(?::([0-9]*))?', authority)
    if endpoint is None:
        return False
    _, host, port = endpoint.groups()
    if host.startswith('['):
        literal = host[1:-1]
        if literal[:1].lower() == 'v':
            if not re.fullmatch(rf'[vV][0-9A-Fa-f]+\.(?:{_URI_CHAR}|:)+', literal):
                return False
        else:
            # RFC 3986 IP-literals exclude zone IDs (even percent-encoded ones).
            if '%' in literal:
                return False
            try:
                IPv6Address(literal)
            except ValueError:
                return False
    if port:
        significant = port.lstrip('0')
        if len(significant) > 5 or (len(significant) == 5 and significant > '65535'):
            return False
    return (re.fullmatch(rf'(?:{_URI_ATOM}|[:@/])*', path) is not None
            and re.fullmatch(rf'(?:{_URI_ATOM}|[:@/?])*', query or '') is not None
            and re.fullmatch(rf'(?:{_URI_ATOM}|[:@/?])*', fragment or '') is not None)



class _Audit:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.issues: list[dict] = []
        self.files: dict[str, bytes | None] = {}
        self.paths: dict[str, Path] = {}
        self.objects: dict[str, object] = {}
        self.decoded_captures: dict[str, bytes | None] = {}
        self.checked_quotes = 0
        self.checked_data_points = 0
        self.bound_paths: set[tuple[int, str, str]] = set()

    def issue(self, code: str, location: str, detail: str, severity: str = 'error'):
        self.issues.append(dict(code=code, severity=severity, location=location, detail=detail))

    def path(self, name: object, location: str) -> Path | None:
        if (not isinstance(name, str) or not name or '\\' in name or ':' in name
                or '\0' in name or any('\ud800' <= char <= '\udfff' for char in name)
                or PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts):
            self.issue('unsafe_path', location, 'Expected a root-relative POSIX path without traversal')
            return None
        if name in self.paths:
            return self.paths[name]
        path = (self.root / name).resolve()
        if not path.is_relative_to(self.root):
            self.issue('unsafe_path', location, 'Resolved path leaves the audit root')
            return None
        self.paths[name] = path
        return path

    def read(self, name: object, location: str) -> bytes | None:
        if isinstance(name, str) and name in self.files:
            return self.files[name]
        path = self.path(name, location)
        if path is None:
            return None
        try:
            self.files[name] = path.read_bytes()
        except OSError:
            self.files[name] = None
            self.issue('missing_file', location, f'Cannot read {name}')
        return self.files[name]

    def obj(self, name: str, location: str):
        if name not in self.objects:
            data = self.read(name, location)
            if data is None:
                return None
            try:
                self.objects[name] = _json_loads(data)
            except (ValueError, UnicodeError, RecursionError):
                self.issue('invalid_json', location, f'Invalid JSON in {name}')
                self.objects[name] = None
        return self.objects[name]

    def rows(self, name: str, key: str) -> tuple[list[tuple[dict, str]], dict[str, dict]]:
        data = self.read(name, name)
        rows, index = [], {}
        if data is None:
            return rows, index
        try:
            text = data.decode('utf-8')
        except UnicodeError:
            self.issue('invalid_utf8', name, 'JSONL must be UTF-8')
            return rows, index
        for line, value in enumerate(text.split('\n'), 1):
            if not value.strip(' \t\r'):
                continue
            location = f'{name}:{line}'
            try:
                row = _json_loads(value)
            except (ValueError, RecursionError):
                self.issue('invalid_json', location, 'Invalid JSONL record')
                continue
            if not isinstance(row, dict):
                self.issue('invalid_record', location, 'Expected an object')
                continue
            rows.append((row, location))
            identifier = row.get(key)
            if not isinstance(identifier, str) or not identifier.strip():
                self.issue('invalid_identifier', location, f'Missing or invalid {key}')
            elif identifier in index:
                self.issue('duplicate_identifier', location, f'Duplicate {key}: {identifier}')
            else:
                index[identifier] = row
        return rows, index

    def reference(self, value, index: dict, location: str, kind: str):
        if not isinstance(value, str) or value not in index:
            self.issue('missing_reference', location, f'Unknown {kind} identifier')
            return None
        return index[value]

    def decode_capture(self, raw: str, location: str) -> bytes | None:
        if raw not in self.decoded_captures:
            self.decoded_captures[raw] = None
            captured = self.obj(raw, location)
            response = captured.get('response') if isinstance(captured, dict) else None
            if not isinstance(response, dict) or response.get('encoding') != 'base64':
                self.issue('provenance_unverified', location, 'Unsupported captured document encoding', 'warning')
            else:
                content = response.get('content')
                try:
                    if not isinstance(content, str):
                        raise ValueError('content')
                    # Only ASCII transport SP/HT/CR/LF may wrap the base64 alphabet.
                    encoded = content.encode('ascii').translate(None, b' \t\r\n')
                    self.decoded_captures[raw] = base64.b64decode(encoded, validate=True)
                except (ValueError, binascii.Error):
                    self.issue('invalid_capture', location, 'Invalid base64 content')
        return self.decoded_captures[raw]

    def binding(self, source: dict, local: str, location: str, kind: str):
        raw = source.get('raw_file')
        if not isinstance(raw, str):
            return
        # Binding depends on the source record, local representation and evidence kind.
        pair = (id(source), local, kind)
        if pair in self.bound_paths:
            return
        self.bound_paths.add(pair)
        raw_path, local_path = self.path(raw, location), self.path(local, location)
        if raw_path is None or local_path is None:
            return
        if raw_path == local_path:
            return
        rp, lp = PurePosixPath(raw), PurePosixPath(local)
        if kind == 'data_point' and rp.parts[:2] == ('raw', 'projects'):
            if lp != rp.with_name('metadata.json'):
                self.issue('source_substitution', location, 'Metadata is not from the referenced source directory')
            else:
                self.issue('provenance_unverified', location,
                           'Sibling metadata has no registered source capture/hash; directory mapping alone is not provenance',
                           'warning')
            return
        if rp.parts[:2] == ('raw', 'projects'):
            folder = PurePosixPath('derived', *rp.parts[1:-1])
            expected_name = 'LICENSE.txt' if rp.name == 'license.json' else 'README.md'
            if lp != folder / expected_name:
                self.issue('source_substitution', location, 'Derived document does not belong to the source capture')
                return
            decoded = self.decode_capture(raw, location)
            if decoded is None:
                return
            derived = self.read(local, location)
            if derived is not None and derived != decoded:
                self.issue('derived_mismatch', location, 'Derived bytes differ from the decoded captured document')
            return
        if rp.parts[:2] == ('raw', 'web'):
            expected = PurePosixPath('derived', 'web', rp.stem + '.txt')
            if lp != expected:
                self.issue('source_substitution', location, 'Extracted text is not mapped to this web capture')
            else:
                self.issue('provenance_unverified', location, 'HTML-to-text extraction is not independently reproduced', 'warning')
            return
        self.issue('provenance_unverified', location, 'No supported binding from this capture to the local file', 'warning')

    def quote(self, row: dict, location: str):
        local, quote, line, locator = (row.get(k) for k in ('local_path', 'quote', 'line', 'locator'))
        data = self.read(local, location)
        match = re.fullmatch(r'([^:\r\n]+):L([1-9][0-9]*)(?:-L?([1-9][0-9]*))?', locator) if isinstance(locator, str) else None
        if not match or type(line) is not int:
            self.issue('invalid_locator', location, 'Expected label:Lstart[-Lend] matching the positive line field')
            return
        try:
            start = int(match[2])
            end = int(match[3]) if match[3] else line
        except ValueError:
            self.issue('invalid_locator', location, 'Line number exceeds the integer parsing limit')
            return
        if line != start:
            self.issue('invalid_locator', location, 'Locator start differs from the line field')
            return
        label = match[1]
        # Atlas license extracts deliberately use LICENSE.txt for both LICENSE and LICENSE.md.
        basename = PurePosixPath(local).name if isinstance(local, str) else ''
        labels = {basename}
        if basename == 'LICENSE.txt':
            labels.update(('LICENSE', 'LICENSE.md'))
        if isinstance(local, str) and PurePosixPath(local).parts[:2] == ('derived', 'web'):
            labels.add('extracted text')
        if label not in labels or end < line:
            self.issue('invalid_locator', location, 'Locator label or range does not match local_path')
            return
        if not isinstance(quote, str) or not quote:
            self.issue('invalid_quote', location, 'Expected a nonempty exact quotation')
            return
        if data is None:
            return
        try:
            # LF delimits physical lines; CRLF is preserved, bare CR/Unicode separators are content.
            lines = re.findall(r'[^\n]*\n|[^\n]+', data.decode('utf-8'))
        except UnicodeError:
            self.issue('invalid_utf8', location, 'Quoted file must be UTF-8')
            return
        if end > len(lines):
            self.issue('invalid_locator', location, 'Line range exceeds the local file')
            return
        segment = ''.join(lines[line - 1:end])
        # Inline excerpts are allowed; quotes crossing a newline must start at the line boundary.
        offset = segment.find(quote)
        if (offset < 0 or offset >= len(lines[line - 1])
                or (offset != 0 and '\n' in quote)):
            self.issue('quote_mismatch', location, 'Exact quote not found at the specified line/range or multiline start')
        else:
            self.checked_quotes += 1

    def data_point(self, row: dict, location: str):
        local = row.get('local_path')
        self.read(local, location)
        if row.get('locator') != 'GitHub repository metadata':
            self.issue('unsupported_locator', location, 'Computed or unknown data-point locator is not verified', 'warning')
            return
        if 'line' not in row or row['line'] is not None:
            self.issue('invalid_locator', location, 'Metadata data points require an explicit null line')
        if not isinstance(local, str):
            return
        obj = self.obj(local, location)
        response = obj.get('response') if isinstance(obj, dict) else None
        try:
            quote = _json_loads(row.get('quote', ''))
        except (ValueError, TypeError, RecursionError):
            quote = None
        keys = {'archived', 'full_name', 'id', 'license_spdx_api'}
        if not isinstance(response, dict) or not isinstance(quote, dict) or set(quote) != keys:
            self.issue('invalid_data_point', location, 'Expected captured repository metadata and the supported projection')
            return
        required = ('archived', 'full_name', 'id')
        if any(key not in response for key in required):
            self.issue('invalid_data_point', location, 'Captured repository metadata is missing a required projected field')
            return
        license_data = response.get('license')
        expected = {k: response[k] for k in required}
        expected['license_spdx_api'] = license_data.get('spdx_id') if isinstance(license_data, dict) else None
        if not _json_equal(quote, expected):
            self.issue('data_point_mismatch', location, 'Quoted metadata projection differs from the capture')
        else:
            self.checked_data_points += 1

    def hashes(self, manifest: dict, location: str):
        for name, expected in manifest.items():
            if not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected):
                self.issue('invalid_hash', location, 'Expected lowercase SHA-256 hex digest')
                continue
            data = self.read(name, f'{location}:{name}')
            if data is not None and digest(data) != expected:
                self.issue('hash_mismatch', f'{location}:{name}', 'File differs from the registered SHA-256')


def verify_inputs(root: Path, manifest_path: Path) -> dict:
    """Verify an explicitly supplied trusted manifest; names are relative to root."""
    work = _Audit(root)
    try:
        manifest = _json_loads(manifest_path.read_bytes())
    except (OSError, ValueError, UnicodeError, RecursionError):
        work.issue('invalid_manifest', 'input_hashes.json', 'Manifest is missing or invalid JSON')
        manifest = None
    if not isinstance(manifest, dict) or not manifest:
        work.issue('invalid_manifest', 'input_hashes.json', 'Expected a nonempty hash mapping')
    else:
        work.hashes(manifest, 'input_hashes.json')
    return dict(ok=not work.issues, checked_files=sum(v is not None for v in work.files.values()), issues=work.issues)


def audit(root: Path) -> dict:
    """Read only ROOT; return structural findings, never factual truth certification."""
    work = _Audit(root)
    sources, source_index = work.rows('sources.jsonl', 'source_id')
    evidence, evidence_index = work.rows('evidence.jsonl', 'evidence_id')
    claims, _ = work.rows('claims.jsonl', 'claim_id')
    for name, rows in (('sources', sources), ('evidence', evidence), ('claims', claims)):
        if not rows:
            work.issue('empty_table', name + '.jsonl', 'At least one record is required')
    for source, location in sources:
        locator = source.get('canonical_locator')
        if not _valid_locator(locator):
            work.issue('invalid_source_locator', location, 'Expected an HTTP(S) canonical locator; it will not be fetched')
        raw = source.get('raw_file')
        data = work.read(raw, location)
        expected = source.get('sha256')
        if not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected):
            work.issue('invalid_hash', location, 'Missing or invalid capture SHA-256')
        elif data is not None and digest(data) != expected:
            work.issue('hash_mismatch', location, 'Captured bytes differ from the registered SHA-256')
        if isinstance(raw, str) and data is not None:
            path = PurePosixPath(raw)
            blob = source.get('git_blob_sha')
            if (path.parts[:2] == ('raw', 'projects') and path.name in ('readme.json', 'license.json')) or blob is not None:
                decoded = work.decode_capture(raw, location)
                if decoded is not None and blob is not None:
                    actual = hashlib.sha1(b'blob ' + str(len(decoded)).encode() + b'\0' + decoded).hexdigest()
                    if blob != actual:
                        work.issue('blob_hash_mismatch', location, 'Decoded content differs from the registered Git blob SHA')
    for row, location in evidence:
        source = work.reference(row.get('source_id'), source_index, location, 'source')
        kind = row.get('evidence_type')
        if not isinstance(kind, str) or not kind.strip():
            work.read(row.get('local_path'), location)
            work.issue('invalid_evidence_type', location, 'Expected a nonempty evidence_type string')
            continue
        if kind == 'direct_quote':
            work.quote(row, location)
        elif kind == 'data_point':
            work.data_point(row, location)
        else:
            work.read(row.get('local_path'), location)
            work.issue('unsupported_evidence_type', location, 'Evidence type cannot be verified', 'warning')
        local = row.get('local_path')
        if source is not None and isinstance(local, str):
            work.binding(source, local, location, kind)
    for row, location in claims:
        resolved = []
        declared = row.get('source_ids')
        refs = row.get('evidence_ids')
        for values, index, kind in ((refs, evidence_index, 'evidence'), (declared, source_index, 'source')):
            if not isinstance(values, list) or not values:
                work.issue('invalid_claim_references', location, f'Expected nonempty {kind} identifiers')
                continue
            seen = set()
            for value in values:
                target = work.reference(value, index, location, kind)
                if isinstance(value, str):
                    if value in seen:
                        work.issue('duplicate_reference', location, f'Repeated {kind} reference')
                    seen.add(value)
                if target is not None and kind == 'evidence':
                    resolved.append(target)
        if isinstance(declared, list) and all(isinstance(x, str) for x in declared):
            actual = {e.get('source_id') for e in resolved if isinstance(e.get('source_id'), str)}
            if actual != set(declared):
                work.issue('claim_source_mismatch', location, 'Declared sources differ from referenced evidence sources')
    # Only an explicitly local manifest is read. Never search parents or sibling directories.
    manifest_path = work.root / 'input_hashes.json'
    try:
        manifest_path.lstat()
    except FileNotFoundError:
        pass  # The local manifest is optional; only genuine absence is ignored.
    except OSError:
        work.issue('invalid_manifest', 'input_hashes.json', 'Cannot inspect the local manifest')
    else:
        if not manifest_path.is_file():
            work.issue('invalid_manifest', 'input_hashes.json', 'Expected a readable manifest file')
        else:
            manifest = work.obj('input_hashes.json', 'input_hashes.json')
            if not isinstance(manifest, dict) or not manifest:
                work.issue('invalid_manifest', 'input_hashes.json', 'Expected a nonempty hash mapping')
            else:
                work.hashes(manifest, 'input_hashes.json')
    errors = sum(x['severity'] == 'error' for x in work.issues)
    warnings = len(work.issues) - errors
    return dict(schema_version=1, ok=errors == 0, complete=errors == 0 and warnings == 0,
                truth_certified=False, network_accessed=False,
                counts=dict(sources=len(sources), evidence=len(evidence), claims=len(claims),
                            files_read=sum(v is not None for v in work.files.values()),
                            verified_quotes=work.checked_quotes, verified_data_points=work.checked_data_points,
                            errors=errors, warnings=warnings),
                issue_counts=dict(sorted(Counter(x['code'] for x in work.issues).items())), issues=work.issues)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    command = commands.add_parser('audit', help='Audit a local corpus without modifying it')
    command.add_argument('root', type=Path)
    command = commands.add_parser('verify-inputs', help='Check an explicit trusted SHA-256 manifest')
    command.add_argument('root', type=Path)
    command.add_argument('manifest', type=Path)
    args = parser.parse_args(argv)
    result = audit(args.root) if args.command == 'audit' else verify_inputs(args.root, args.manifest)
    print(json.dumps(result, ensure_ascii=True, indent=2))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
