#!/usr/bin/env python3
"""Fail closed without printing scanner records, filenames, or error details.

The caller must provide OS-level network isolation. CI enters a network namespace
and drops root privileges before this repository-controlled program is executed.
"""
import argparse
import bz2
import gzip
import io
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import signal
import subprocess
import tarfile
import tempfile
import time
import zipfile

MAX_BYTES = 64 * 1024 * 1024
MAX_DEPTH = 3
MAX_MEMBERS = 1000
ARCHIVE_SECONDS = 15
MAX_HISTORY_METADATA_BYTES = 64 * 1024 * 1024
MAX_HISTORY_TREES = 100000
MAX_HISTORY_ENTRIES = 1000000
MAX_HISTORY_PATH_BYTES = 4096
HISTORY_SECONDS = 60

# These narrow paths match .github/.gitleaks.toml and .gitignore. Examples such as
# terraform.tfvars.example and .env.example remain public source material.
PRIVATE_PATH = re.compile(
    r'(^|/)([^/]*\.tfstate(\.[^/]*)?|[^/]*\.tfplan(\.[^/]*)?|tfplan(\.[^/]*)?|'
    r'plan\.(out|json)|plan_output\.txt|drift_output\.txt|terraform-plan[^/]*\.json|[^/]*\.tfvars(\.json)?|'
    r'application_default_credentials\.json|[^/]*service-account-key[^/]*\.json|'
    r'id_(rsa|dsa|ecdsa|ed25519)|[^/]*\.(pem|key|p12|pfx|jks|keystore))$', re.I)
PRIVATE_DIRECTORY = re.compile(
    r'(^|/)(terraform/environments/[^/]+/output/|docs/(security|operations|runbooks|superpowers)/|private-artifacts/)')
PRIVATE_DOCUMENT = re.compile(r'(^|/)(RELEASE_HANDOFF\.md|docs/secret-rotation-inventory\.md)$')
ARCHIVE_SUFFIXES = ('.zip', '.tar', '.tgz', '.tar.gz', '.gz', '.bz2', '.xz', '.7z', '.rar', '.zst')


class ScanError(Exception):
    """Never render exception contents: they may contain private data."""


def private_path(name):
    leaf = PurePosixPath(name).name
    return bool(PRIVATE_PATH.search(name) or PRIVATE_DIRECTORY.search(name) or PRIVATE_DOCUMENT.search(name) or
                (leaf == '.env' or (leaf.startswith('.env.') and leaf != '.env.example')))


def archive_kind(data, name):
    if data.startswith((b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08')):
        return 'zip'
    if data.startswith((b'\x1f\x8b', b'BZh', b'\xfd7zXZ\x00')) or data[257:262] == b'ustar':
        return 'tar'
    # Older tar archives have no ustar marker; recognize their valid header too.
    if len(data) >= 512 and any(data[:512]):
        try:
            tarfile.TarInfo.frombuf(data[:512], 'utf-8', 'surrogateescape')
            return 'tar'
        except (tarfile.TarError, ValueError):
            pass
    if data.startswith((b'7z\xbc\xaf\x27\x1c', b'Rar!', b'\x28\xb5\x2f\xfd')) or name.lower().endswith(ARCHIVE_SUFFIXES):
        raise ScanError()
    return None


def inspect_archive(data, name, depth=0, budget=None, leaf_sink=None):
    """Inspect members in memory, never extract paths or follow archive links.

    Bound compressed input, expanded bytes across nested members, member count,
    nesting and elapsed time. Malformed/unsupported/encrypted content fails closed.
    """
    kind = archive_kind(data, name)
    if kind is None:
        return 0
    if depth >= MAX_DEPTH or len(data) > MAX_BYTES:
        raise ScanError()
    if budget is None:
        budget = {'bytes': 0, 'members': 0, 'deadline': time.monotonic() + ARCHIVE_SECONDS}
    findings = 0

    def inspect_member(member_name, size, source):
        nonlocal findings
        budget['members'] += 1
        budget['bytes'] += size
        member_path = PurePosixPath(member_name)
        if (budget['members'] > MAX_MEMBERS or budget['bytes'] > MAX_BYTES or
                time.monotonic() > budget['deadline'] or member_path.is_absolute() or
                '..' in member_path.parts or '\\' in member_name):
            raise ScanError()
        content = source.read(MAX_BYTES + 1)
        if len(content) != size or time.monotonic() > budget['deadline']:
            raise ScanError()
        findings += int(private_path(member_name))
        nested = archive_kind(content, member_name)
        if nested is None and leaf_sink is not None:
            leaf_sink(content)
        findings += inspect_archive(content, member_name, depth + 1, budget, leaf_sink)

    try:
        if kind == 'zip':
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                if len(archive.infolist()) + budget['members'] > MAX_MEMBERS:
                    raise ScanError()
                for member in archive.infolist():
                    if member.is_dir():
                        continue
                    # Unix symlinks and encrypted members cannot establish a clean scan.
                    if (member.external_attr >> 16) & 0o170000 == 0o120000 or member.flag_bits & 1:
                        raise ScanError()
                    with archive.open(member) as source:
                        inspect_member(member.filename, member.file_size, source)
        else:
            # Bound decompression before tarfile parses extended/PAX metadata,
            # which it otherwise expands internally before yielding any member.
            if data.startswith(b'\x1f\x8b'):
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed:
                    data = compressed.read(MAX_BYTES + 1)
            elif data.startswith(b'BZh'):
                with bz2.BZ2File(io.BytesIO(data)) as compressed:
                    data = compressed.read(MAX_BYTES + 1)
            elif data.startswith(b'\xfd7zXZ\x00'):
                decoder = lzma.LZMADecompressor(memlimit=128 * 1024 * 1024)
                data = decoder.decompress(data, max_length=MAX_BYTES + 1)
                if not decoder.eof or decoder.unused_data:
                    raise ScanError()
            if len(data) > MAX_BYTES or time.monotonic() > budget['deadline']:
                raise ScanError()
            with tarfile.open(fileobj=io.BytesIO(data), mode='r|') as archive:
                for member in archive:
                    if member.isdir():
                        budget['members'] += 1
                        if budget['members'] > MAX_MEMBERS:
                            raise ScanError()
                        continue
                    if not member.isfile():
                        raise ScanError()
                    with archive.extractfile(member) as source:
                        inspect_member(member.name, member.size, source)
    except (OSError, EOFError, RuntimeError, ValueError, lzma.LZMAError, tarfile.TarError, zipfile.BadZipFile):
        raise ScanError() from None
    return findings


def bounded_archive(data, name, leaf_sink=None):
    # Also interrupt decompressor/parser work, rather than checking only after a
    # member has finished. The CI runner and local supported platforms are Unix.
    previous = signal.signal(signal.SIGALRM, interrupted)
    signal.setitimer(signal.ITIMER_REAL, ARCHIVE_SECONDS)
    try:
        return inspect_archive(data, name, leaf_sink=leaf_sink)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def git(repository, args, env, diagnostics, input_data=None, max_output_bytes=None):
    # No hooks, filters, remote operations or working-tree paths are evaluated.
    command = ['git', '-c', 'core.fsmonitor=false', '-C', str(repository), *args]
    if max_output_bytes is not None:
        # Keep untrusted metadata out of memory until its size is checked. This
        # temporary output stays inside the caller's protected/deleted directory.
        with tempfile.TemporaryFile(dir=env['TMPDIR']) as output:
            result = subprocess.run(command, env=env, input=input_data,
                                    stdout=output, stderr=diagnostics, timeout=60)
            output.seek(0)
            content = output.read(max_output_bytes + 1)
            if result.returncode or len(content) > max_output_bytes:
                raise ScanError()
            return content
    result = subprocess.run(command, env=env, input=input_data,
                            stdout=subprocess.PIPE, stderr=diagnostics, timeout=60)
    if result.returncode:
        raise ScanError()
    return result.stdout


class GitObjectBatch:
    """Read bounded Git objects through one process, with a hard I/O deadline.

    Headers and binary payload framing are checked before use. No object bytes,
    names or Git diagnostics leave the protected scan directory or memory.
    """
    def __init__(self, repository, env, diagnostics, deadline):
        if time.monotonic() >= deadline:
            raise ScanError()
        self.deadline = deadline
        self.read_deadline = min(deadline, time.monotonic() + 60)
        self.buffer = bytearray()
        self.process = subprocess.Popen(
            ['git', '-c', 'core.fsmonitor=false', '-C', str(repository), 'cat-file', '--batch'],
            env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=diagnostics,
            bufsize=0, start_new_session=True)
        self.selector = selectors.DefaultSelector()
        try:
            self.selector.register(self.process.stdout, selectors.EVENT_READ)
        except BaseException:
            self.process.kill()
            self.process.wait()
            self.process.stdin.close()
            self.process.stdout.close()
            self.selector.close()
            raise

    def __enter__(self):
        return self

    def terminate(self):
        if self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                # The child can exit between poll and killpg. Some local
                # sandboxes also permit killing the child but not its group.
                self.process.kill()

    def __exit__(self, kind, value, traceback):
        failed = False
        try:
            self.process.stdin.close()
            if kind is not None and self.process.poll() is None:
                self.terminate()
            try:
                code = self.process.wait(timeout=max(0.01, self.read_deadline - time.monotonic()))
                failed = code != 0
            except subprocess.TimeoutExpired:
                self.terminate()
                self.process.wait()
                failed = True
        finally:
            self.selector.close()
            self.process.stdout.close()
        if failed and kind is None:
            raise ScanError()

    def fill(self, limit):
        remaining = self.read_deadline - time.monotonic()
        if remaining <= 0 or not self.selector.select(remaining):
            raise ScanError()
        data = os.read(self.process.stdout.fileno(), limit)
        if not data:
            raise ScanError()
        self.buffer.extend(data)

    def exact(self, size):
        while len(self.buffer) < size:
            self.fill(min(65536, size - len(self.buffer)))
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    def header(self):
        while b'\n' not in self.buffer:
            if len(self.buffer) >= 128:
                raise ScanError()
            self.fill(128 - len(self.buffer))
        length = self.buffer.index(b'\n')
        if length >= 128:
            raise ScanError()
        return self.exact(length + 1)[:-1]

    def get(self, object_id, kind, max_bytes):
        if (not re.fullmatch(rb'(?:[0-9a-f]{40}|[0-9a-f]{64})', object_id) or
                max_bytes < 0 or time.monotonic() >= self.deadline):
            raise ScanError()
        # Preserve the former per-Git-command timeout for blob reads as well
        # as the stricter aggregate deadline used by the historical tree walk.
        self.read_deadline = min(self.deadline, time.monotonic() + 60)
        self.process.stdin.write(object_id + b'\n')
        self.process.stdin.flush()
        fields = self.header().split()
        if (len(fields) != 3 or fields[0] != object_id or fields[1] != kind or
                not re.fullmatch(rb'[0-9]+', fields[2])):
            raise ScanError()
        size = int(fields[2])
        if size > max_bytes:
            raise ScanError()
        content = self.exact(size)
        if self.exact(1) != b'\n':
            raise ScanError()
        return content


def tree_entries(data, object_id):
    """Parse Git's binary tree format, retaining raw filenames without quoting."""
    entries = []
    position = 0
    hash_bytes = len(object_id) // 2
    while position < len(data):
        space = data.find(b' ', position)
        end_name = data.find(b'\0', space + 1)
        end_object = end_name + 1 + hash_bytes
        if space < position or end_name < space or end_object > len(data):
            raise ScanError()
        mode = data[position:space]
        name = data[space + 1:end_name]
        if (not re.fullmatch(rb'[0-7]{1,6}', mode) or not name or len(name) > MAX_HISTORY_PATH_BYTES or
                b'/' in name or name in (b'.', b'..')):
            raise ScanError()
        type_bits = int(mode, 8) & 0o170000
        kinds = {0o040000: b'tree', 0o100000: b'blob', 0o120000: b'blob', 0o160000: b'commit'}
        if type_bits not in kinds:
            raise ScanError()
        child_id = data[end_name + 1:end_object].hex().encode('ascii')
        entries.append((kinds[type_bits], child_id, name))
        position = end_object
    return entries


def artifact_gate(repository, env, diagnostics):
    if git(repository, ['rev-parse', '--is-shallow-repository'], env, diagnostics).strip() != b'false':
        raise ScanError()
    records = git(repository, ['ls-tree', '-r', '-z', 'HEAD'], env, diagnostics).split(b'\0')
    findings = errors = 0
    with GitObjectBatch(repository, env, diagnostics, time.monotonic() + 600) as objects:
        for record in filter(None, records):
            metadata, raw_name = record.split(b'\t', 1)
            mode, kind, object_id = metadata.split()
            name = raw_name.decode('utf-8', 'surrogateescape')
            findings += int(private_path(name))
            if kind != b'blob':
                errors += 1  # Submodule content cannot be fetched in the offline scan.
                continue
            content = objects.get(object_id, b'blob', MAX_BYTES)
            try:
                findings += bounded_archive(content, name)
            except ScanError:
                errors += 1
    return findings, errors


def historical_archives(repository, env, diagnostics, destination):
    """Cover every reachable blob, including deleted files and non-main refs.

    Upstream skips some archive member extensions and oversized members. Validate
    archive bounds ourselves and scan leaves under neutral names so neither skip
    can silently hide credentials. No archive paths are written to the filesystem.
    """
    objects = git(repository, ['rev-list', '--objects', '--all', '--no-object-names'], env, diagnostics)
    metadata = git(repository, ['cat-file', '--batch-check'], env, diagnostics, objects)
    total_bytes = total_files = private_artifacts = 0

    def write_leaf(content):
        nonlocal total_bytes, total_files
        total_bytes += len(content)
        total_files += 1
        # Also cap aggregate archive expansion for the whole repository, not only
        # per archive. Hitting a bound is an error requiring private investigation.
        if total_bytes > 512 * 1024 * 1024 or total_files > 10000:
            raise ScanError()
        (destination / f'{total_files:06d}.txt').write_bytes(content)

    with GitObjectBatch(repository, env, diagnostics, time.monotonic() + 600) as objects:
        for line in metadata.splitlines():
            object_id, kind, raw_size = line.split()
            if kind != b'blob':
                continue
            if int(raw_size) > MAX_BYTES:
                raise ScanError()
            content = objects.get(object_id, b'blob', MAX_BYTES)
            private_artifacts += bounded_archive(content, '', leaf_sink=write_leaf)
    return total_files, private_artifacts


def historical_private_paths(repository, env, diagnostics):
    """Inspect every reachable commit tree, including merge-only resolutions.

    Diff-based logs omit some merge changes. Cache each unique tree's immediate
    entries, then evaluate it at every historical directory prefix: the same
    subtree can be public at one path and confidential at another. Bound total
    metadata, unique trees, path visits and time; incomplete coverage is an error.
    No diff drivers, text conversion, rename heuristics or hooks are evaluated.
    """
    deadline = time.monotonic() + HISTORY_SECONDS
    roots = git(repository, ['rev-list', '--all', '--format=%T', '--no-commit-header'],
                env, diagnostics, max_output_bytes=MAX_HISTORY_METADATA_BYTES)
    metadata_bytes = len(roots)
    root_ids = set(roots.splitlines())
    # --all walks commit ancestry but does not emit tree-only tag roots. Peel
    # annotated tags (including nested tags) without reading their message bodies.
    refs = git(repository, ['for-each-ref', '--format=%(objecttype) %(objectname)'],
               env, diagnostics, max_output_bytes=MAX_HISTORY_METADATA_BYTES - metadata_bytes)
    metadata_bytes += len(refs)
    tags = set()
    for record in refs.splitlines():
        kind, object_id = record.split()
        if kind == b'tree':
            root_ids.add(object_id)
        elif kind == b'tag':
            tags.add(object_id)
    if len(tags) > MAX_HISTORY_TREES:
        raise ScanError()
    if tags:
        peeled = git(repository, ['cat-file', '--batch-check'], env, diagnostics,
                     input_data=b''.join(object_id + b'^{}\n' for object_id in sorted(tags)),
                     max_output_bytes=MAX_HISTORY_METADATA_BYTES - metadata_bytes)
        metadata_bytes += len(peeled)
        if len(peeled.splitlines()) != len(tags):
            raise ScanError()
        for record in peeled.splitlines():
            object_id, kind, _size = record.split()
            if kind == b'tree':
                root_ids.add(object_id)
    if len(root_ids) > MAX_HISTORY_TREES or any(not re.fullmatch(rb'[0-9a-f]{40,64}', value) for value in root_ids):
        raise ScanError()
    pending = [(object_id, '') for object_id in sorted(root_ids)]
    tree_cache = {}
    seen = set()
    private_names = set()
    entries = 0
    with GitObjectBatch(repository, env, diagnostics, deadline) as objects:
        while pending:
            if time.monotonic() > deadline or len(seen) >= MAX_HISTORY_ENTRIES:
                raise ScanError()
            object_id, prefix = pending.pop()
            if (object_id, prefix) in seen:
                continue
            seen.add((object_id, prefix))
            if object_id not in tree_cache:
                if len(tree_cache) >= MAX_HISTORY_TREES:
                    raise ScanError()
                data = objects.get(object_id, b'tree', MAX_HISTORY_METADATA_BYTES - metadata_bytes)
                metadata_bytes += len(data)
                tree_cache[object_id] = tree_entries(data, object_id)
            for kind, child_id, raw_name in tree_cache[object_id]:
                entries += 1
                if entries > MAX_HISTORY_ENTRIES or time.monotonic() > deadline:
                    raise ScanError()
                name = prefix + raw_name.decode('utf-8', 'surrogateescape')
                if len(name.encode('utf-8', 'surrogateescape')) > MAX_HISTORY_PATH_BYTES:
                    raise ScanError()
                if private_path(name):
                    private_names.add(name)
                if kind == b'tree':
                    pending.append((child_id, name + '/'))
    return len(private_names)


def scanner_counts(output, diagnostics):
    findings = errors = 0
    with output.open('rb') as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                value = json.loads(line)
                if not isinstance(value, dict) or 'DetectorName' not in value:
                    raise ValueError()
                findings += 1
            except (ValueError, UnicodeError):
                errors += 1
    with diagnostics.open('rb') as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                value = json.loads(line)
                # Warnings may mean an archive or chunk was skipped. Never call
                # a partial scan clean, even if upstream exits successfully.
                if (not isinstance(value, dict) or not re.fullmatch(r'info(?:-\d+)?|debug|trace', value.get('level', '')) or
                        value.get('error') or value.get('scan_errors', 0)):
                    errors += 1
            except (ValueError, UnicodeError):
                errors += 1
    return findings, errors


def run_scanner(scanner, source, env, output, diagnostics):
    command = [str(scanner), *source, '--no-verification', '--no-update',
               '--fail', '--fail-on-scan-errors', '--json', '--no-ignore-tag',
               '--results=verified,unknown,unverified,filtered_unverified',
               '--archive-max-size=64MB', '--archive-max-depth=3', '--archive-timeout=15s']
    with output.open('wb') as stdout, diagnostics.open('wb') as stderr:
        process = subprocess.Popen(command, env=env, stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            return process.wait(timeout=600)
        except BaseException:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise


def scan(args):
    findings = artifacts = errors = 0
    repository = args.repository.resolve()
    temp_root = args.temp_root.resolve()
    if temp_root == repository or repository in temp_root.parents:
        raise ScanError()
    # All raw output and scanner clone/extraction directories stay beneath this
    # mode-0700 directory, and are deleted on success, failure and handled signals.
    with tempfile.TemporaryDirectory(prefix='repository-secret-scan-', dir=temp_root) as directory:
        protected = Path(directory)
        protected.chmod(0o700)
        home = protected / 'home'
        home.mkdir(mode=0o700)
        env = {'PATH': os.defpath, 'HOME': str(home), 'TMPDIR': str(protected), 'LC_ALL': 'C',
               'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
               'GIT_TERMINAL_PROMPT': '0', 'GIT_ALLOW_PROTOCOL': 'file', 'GIT_NO_REPLACE_OBJECTS': '1'}
        with (protected / 'git.stderr').open('wb') as diagnostics:
            bare = git(repository, ['rev-parse', '--is-bare-repository'], env, diagnostics).strip()
            if bare not in (b'true', b'false'):
                raise ScanError()
            artifacts, errors = artifact_gate(repository, env, diagnostics)
            extracted = protected / 'archive-content'
            extracted.mkdir(mode=0o700)
            artifacts += historical_private_paths(repository, env, diagnostics)
            archive_files, archived_artifacts = historical_archives(repository, env, diagnostics, extracted) if not errors else (0, 0)
            artifacts += archived_artifacts
        if not errors:
            output, diagnostics = protected / 'results.jsonl', protected / 'scanner.stderr'
            source = ['git', repository.as_uri(), *(['--bare'] if bare == b'true' else [])]
            code = run_scanner(args.scanner.resolve(), source, env, output, diagnostics)
            findings, scan_errors = scanner_counts(output, diagnostics)
            errors += scan_errors
            if code not in (0, 183) or (code == 183 and not findings):
                errors += 1
            if archive_files:
                code = run_scanner(args.scanner.resolve(), ['filesystem', str(extracted)], env, output, diagnostics)
                archive_findings, archive_errors = scanner_counts(output, diagnostics)
                findings += archive_findings
                errors += archive_errors
                if code not in (0, 183) or (code == 183 and not archive_findings):
                    errors += 1
    return findings, artifacts, errors


def interrupted(signum, frame):
    raise ScanError()


def main():
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', required=True, type=Path)
    parser.add_argument('--scanner', required=True, type=Path)
    parser.add_argument('--temp-root', required=True, type=Path)
    args = parser.parse_args()
    try:
        findings, artifacts, errors = scan(args)
    except Exception:
        findings, artifacts, errors = 0, 0, 1
    failed = bool(findings or artifacts or errors)
    print(f'Repository scan status: {"failed" if failed else "passed"}; '
          f'findings={findings}; private_artifacts={artifacts}; errors={errors}.')
    return int(failed)


if __name__ == '__main__':
    raise SystemExit(main())
