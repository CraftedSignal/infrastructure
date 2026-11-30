"""Exercise the private-artifact and secret-scan process boundaries on synthetic Git data."""
import io
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/scan-repository-secrets.py'
SENTINEL = 'SYNTHETIC_PRIVATE_VALUE_DO_NOT_LOG'


class RepositorySecretScanTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / 'repo'
        self.repo.mkdir()
        self.raw = self.root / 'runner-temp'
        self.raw.mkdir()
        self.git('init', '-q', '-b', 'main')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('config', 'user.name', 'Synthetic fixture')
        self.commit('README.md', b'Public infrastructure source\n')
        self.scanner = self.root / 'scanner'
        self.fake_scanner()

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.repo), *args], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

    def commit(self, name, content):
        destination = self.repo / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(content)
        self.git('add', '--', name)
        self.git('commit', '-qm', 'Synthetic fixture')

    def fake_scanner(self, output='', error='', code=0, bare=None):
        # Only the external scanner is replaced: real Git, archive parsing,
        # protected output lifecycle, argument validation and status are exercised.
        self.scanner.write_text('#!' + sys.executable + '\n' +
            'import json, os, pathlib, sys\n' +
            'args = sys.argv[1:]\n' +
            "required = ['--no-verification', '--no-update', '--fail', '--fail-on-scan-errors', '--json', '--no-ignore-tag', '--results=verified,unknown,unverified,filtered_unverified', '--archive-max-size=64MB', '--archive-max-depth=3', '--archive-timeout=15s']\n" +
            "assert args[0] in ('git', 'filesystem')\n" +
            "assert args[0] != 'git' or args[1].startswith('file://')\n" +
            ("assert args[0] != 'git' or ('--bare' in args) == " + repr(bare) + '\n' if bare is not None else '') +
            'assert all(flag in args for flag in required)\n' +
            "assert not any(arg.startswith(('--since-commit', '--max-depth', '--branch', '--exclude', '--include-detectors', '--trust-local-git-config', '--force-skip', '--skip-additional-refs')) for arg in args)\n" +
            "assert os.environ.get('SYNTHETIC_SECRET') is None\n" +
            "temp = pathlib.Path(os.environ['TMPDIR'])\n" +
            "assert temp.stat().st_mode & 0o777 == 0o700\n" +
            "assert all(p.stat().st_mode & 0o077 == 0 for p in temp.iterdir())\n" +
            'sys.stdout.write(' + repr(output) + ')\n' +
            'sys.stderr.write(' + repr(error) + ')\n' +
            'sys.exit(' + repr(code) + ')\n')
        self.scanner.chmod(0o700)

    def scan(self, scanner=None, launcher=()):
        result = subprocess.run([*launcher, sys.executable, str(SCRIPT),
            '--repository', str(self.repo), '--scanner', str(scanner or self.scanner),
            '--temp-root', str(self.raw)], capture_output=True, text=True,
            env={**os.environ, 'SYNTHETIC_SECRET': SENTINEL}, timeout=120)
        self.assertNotIn(SENTINEL, result.stdout + result.stderr)
        self.assertEqual(result.stderr, '')
        self.assertEqual(list(self.raw.iterdir()), [], 'Raw scanner files must be deleted')
        return result

    def test_clean_repository_preserves_only_a_sanitized_summary(self):
        result = self.scan()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('findings=0; private_artifacts=0; errors=0', result.stdout)

    def test_bare_and_worktree_inputs_select_the_correct_git_scanner_mode(self):
        self.fake_scanner(bare=False)
        self.assertEqual(self.scan().returncode, 0)
        clone = self.root / 'bare.git'
        subprocess.run(['git', 'clone', '-q', '--bare', self.repo.as_uri(), str(clone)], check=True)
        self.repo = clone
        self.fake_scanner(bare=True)
        self.assertEqual(self.scan().returncode, 0)

    def test_retired_private_documents_are_rejected_without_blocking_public_security_guidance(self):
        spec = importlib.util.spec_from_file_location('private_documents', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for name in ['docs/security/internal.md', 'docs/operations/internal.md',
                     'docs/runbooks/internal.md', 'docs/superpowers/internal.md',
                     'docs/secret-rotation-inventory.md', 'RELEASE_HANDOFF.md']:
            with self.subTest(name=name):
                self.assertTrue(module.private_path(name))
                self.assertTrue(module.private_path('archived-repository/' + name))
        for name in ['docs/repository-security.md', 'docs/security-guide.md',
                     'docs/secret-rotation-inventory.md.example', 'RELEASE_HANDOFF.md.example']:
            self.assertFalse(module.private_path(name), name)
        self.commit('docs/operations/internal.md', b'Confidential operations context without credentials')
        self.git('rm', '-q', 'docs/operations/internal.md')
        self.git('commit', '-qm', 'Archive private operations guide outside Git')
        result = self.scan()
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stdout, r'private_artifacts=[1-9]')
        self.assertIn('findings=0', result.stdout)

    def test_upstream_info_zero_diagnostics_are_not_scan_errors(self):
        self.fake_scanner(error=json.dumps({'level': 'info-0', 'msg': 'finished scanning'}) + '\n')
        self.assertEqual(self.scan().returncode, 0)

    def test_a_finding_fails_even_if_scanner_forgets_its_exit_code(self):
        self.fake_scanner(json.dumps({'DetectorName': 'Synthetic', 'Raw': SENTINEL}) + '\n')
        result = self.scan()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('findings=1', result.stdout)

    def test_scanner_errors_and_malformed_results_fail_without_raw_output(self):
        for output, error, code in [('', SENTINEL, 1), ('not-json ' + SENTINEL, '', 0),
                ('', json.dumps({'level': 'error', 'error': SENTINEL}) + '\n', 0)]:
            with self.subTest(code=code, malformed=bool(output)):
                self.fake_scanner(output, error, code)
                result = self.scan()
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stdout, r'errors=[1-9]')

    def test_shallow_history_cannot_claim_a_clean_full_history_scan(self):
        clone = self.root / 'shallow'
        subprocess.run(['git', 'clone', '-q', '--depth=1', self.repo.as_uri(), str(clone)], check=True)
        self.repo = clone
        result = self.scan()
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stdout, r'errors=[1-9]')

    def test_private_artifact_paths_are_rejected_but_documented_examples_are_allowed(self):
        for name in ['source.tfvars.example', '.env.example', 'tests/audit_log.tftest.hcl',
                'docs/tfplan-guide.md', 'docs/plan_output.txt.example', 'docs/drift_output.txt.example']:
            self.commit(name, b'Example without credentials\n')
        self.assertEqual(self.scan().returncode, 0)
        for name in ['terraform.tfstate.backup', 'local.tfplan', 'saved.tfplan.json',
                'terraform/environments/prod/saved.tfplan.backup', 'tfplan.zip', 'plan.json',
                'production.tfvars', 'production.tfvars.json', '.env.local',
                'application_default_credentials.json', 'prod-service-account-key.json',
                'id_ed25519', 'private.pem', 'docs/runbooks/evidence/export.json',
                'terraform/environments/prod/output/audit.json', 'private-artifacts/report.txt']:
            with self.subTest(name=name):
                self.commit(name, SENTINEL.encode())
                result = self.scan()
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stdout, r'private_artifacts=[1-9]')
                self.git('reset', '--hard', 'HEAD^')

    def test_captured_plan_and_drift_logs_are_private_artifacts(self):
        self.commit('docs/capture_output.txt', b'Public documentation')
        self.assertEqual(self.scan().returncode, 0)
        for name in ['plan_output.txt', 'drift_output.txt', 'tfplan.log']:
            with self.subTest(name=name):
                self.commit(name, SENTINEL.encode())
                result = self.scan()
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stdout, r'private_artifacts=[1-9]')
                self.git('reset', '--hard', 'HEAD^')

    def archive(self, members, kind='zip'):
        stream = io.BytesIO()
        if kind == 'zip':
            with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
                for name, content in members.items():
                    archive.writestr(name, content)
        else:
            with tarfile.open(fileobj=stream, mode='w:gz') as archive:
                for name, content in members.items():
                    entry = tarfile.TarInfo(name)
                    entry.size = len(content)
                    archive.addfile(entry, io.BytesIO(content))
        return stream.getvalue()

    def test_magic_detects_renamed_private_zip_tar_and_nested_members(self):
        for content in [self.archive({'tfplan': b'plan'}),
                self.archive({'private.tfvars': b'values'}, 'tar'),
                self.archive({'nested.bin': self.archive({'state.tfstate': b'{}'})})]:
            with self.subTest(size=len(content)):
                self.commit('innocent.bin', content)
                result = self.scan()
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stdout, r'private_artifacts=[1-9]')
                self.git('reset', '--hard', 'HEAD^')

    def test_compressed_tar_metadata_is_bounded_before_tar_parser_expands_it(self):
        spec = importlib.util.spec_from_file_location('secret_scan', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.MAX_BYTES = 4096
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w:gz', format=tarfile.PAX_FORMAT) as archive:
            entry = tarfile.TarInfo('public.txt')
            entry.size = 4
            entry.pax_headers = {'comment': 'x' * 8192}
            archive.addfile(entry, io.BytesIO(b'data'))
        with self.assertRaises(module.ScanError):
            module.inspect_archive(stream.getvalue(), 'bundle.bin')

    def test_deleted_historical_private_path_fails_without_a_secret_match(self):
        self.commit('historical.tfplan', b'Confidential plan data with no recognizable credential')
        self.git('rm', '-q', 'historical.tfplan')
        self.git('commit', '-qm', 'Delete historical plan')
        result = self.scan()
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stdout, r'private_artifacts=[1-9]')
        self.assertIn('findings=0', result.stdout)

    def test_private_path_created_and_deleted_only_in_merge_resolutions_is_rejected(self):
        # Ordinary log --name-only skips these merge changes. Neither parent of
        # the first merge contains a plan, and HEAD no longer contains it.
        self.git('checkout', '-qb', 'side')
        self.commit('side.txt', b'Public side change')
        self.git('checkout', '-q', 'main')
        self.commit('main.txt', b'Public main change')
        self.git('merge', '--no-ff', '--no-commit', 'side')
        self.commit('merge-resolution.tfplan', b'Confidential plan without recognizable credentials')
        self.git('checkout', '-q', 'side')
        self.commit('next-side.txt', b'Another public change')
        self.git('checkout', '-q', 'main')
        self.git('merge', '--no-ff', '--no-commit', 'side')
        self.git('rm', '-q', 'merge-resolution.tfplan')
        self.git('commit', '-qm', 'Resolve merge without private artifact')
        self.assertFalse((self.repo / 'merge-resolution.tfplan').exists())
        # Prove this fixture exercises the old blind spot rather than an
        # ordinary add/delete commit that the previous implementation caught.
        names = self.git('log', '--all', '--format=', '--name-only', '-z', '--no-renames')
        self.assertNotIn(b'merge-resolution.tfplan', names)
        result = self.scan()
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stdout, r'private_artifacts=[1-9]')
        self.assertIn('findings=0', result.stdout)

    def test_historical_tree_walk_caches_unique_trees_and_fails_closed_at_bounds(self):
        self.commit('public/nested.txt', b'Public file')
        self.git('commit', '--allow-empty', '-qm', 'Same root tree')
        self.commit('another.txt', b'Another public file')
        spec = importlib.util.spec_from_file_location('bounded_history', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        environment = {**os.environ, 'TMPDIR': str(self.raw)}
        requests = []
        get_object = module.GitObjectBatch.get

        def record_request(reader, object_id, *arguments):
            requests.append(object_id)
            return get_object(reader, object_id, *arguments)

        with open(os.devnull, 'wb') as diagnostics:
            with patch.object(module, 'git', wraps=module.git) as calls, \
                    patch.object(module.subprocess, 'Popen', wraps=module.subprocess.Popen) as processes, \
                    patch.object(module.GitObjectBatch, 'get', record_request):
                self.assertEqual(module.historical_private_paths(self.repo, environment, diagnostics), 0)
            batch_readers = [call.args[0] for call in processes.call_args_list
                             if call.args[0][-2:] == ['cat-file', '--batch']]
            self.assertEqual(len(batch_readers), 1, 'Use one persistent object reader for all historical trees')
            self.assertFalse(any(call.args[1][0] == 'ls-tree' for call in calls.call_args_list),
                             'Do not spawn a Git process for every tree')
            self.assertGreater(len(requests), 1)
            self.assertEqual(len(requests), len(set(requests)), 'Read each unique tree once')
            # Identical tree objects at two prefixes still need separate path
            # evaluation: caching the tree must not hide its private location.
            self.commit('private-artifacts/nested.txt', b'Public file')
            self.assertEqual(module.historical_private_paths(self.repo, environment, diagnostics), 1)
            for constant, bound in [('MAX_HISTORY_TREES', 0), ('MAX_HISTORY_ENTRIES', 0),
                                    ('MAX_HISTORY_METADATA_BYTES', 1), ('MAX_HISTORY_PATH_BYTES', 0),
                                    ('HISTORY_SECONDS', 0)]:
                with self.subTest(bound=constant), patch.object(module, constant, bound):
                    with self.assertRaises(module.ScanError):
                        module.historical_private_paths(self.repo, environment, diagnostics)
        self.assertEqual(list(self.raw.iterdir()), [])

    def test_binary_tree_parser_preserves_names_and_rejects_malformed_records(self):
        spec = importlib.util.spec_from_file_location('binary_tree', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for hash_bytes in (20, 32):
            object_id = b'a' * (hash_bytes * 2)
            name = b'nested\t\n\xff'
            data = (b'40000 ' + name + b'\0' + b'\x11' * hash_bytes +
                    b'100644 public.txt\0' + b'\x22' * hash_bytes)
            self.assertEqual(module.tree_entries(data, object_id), [
                (b'tree', b'11' * hash_bytes, name),
                (b'blob', b'22' * hash_bytes, b'public.txt')])
            for malformed in [data[:-1], b'100644 no-terminator',
                              b'bad file\0' + b'\x11' * hash_bytes,
                              b'140000 file\0' + b'\x11' * hash_bytes,
                              b'40000 ../bad\0' + b'\x11' * hash_bytes]:
                with self.subTest(hash_bytes=hash_bytes), self.assertRaises(module.ScanError):
                    module.tree_entries(malformed, object_id)

    def test_batch_reader_rejects_bad_framing_oversized_objects_and_stalled_io(self):
        spec = importlib.util.spec_from_file_location('batch_protocol', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        binary = self.root / 'fake-bin'
        binary.mkdir()
        executable = binary / 'git'
        object_id = b'a' * 40
        responses = [b'not-a-header\n', b'b' * 40 + b' tree 0\n\n',
                     object_id + b' blob 0\n\n', object_id + b' tree 33\n',
                     object_id + b' tree 2\nx', object_id + b' tree 0\nx',
                     b'x' * 129]
        environment = {**os.environ, 'PATH': str(binary) + os.pathsep + os.defpath}
        with open(os.devnull, 'wb') as diagnostics:
            for response in responses:
                executable.write_text('#!' + sys.executable + '\nimport sys\n' +
                                      'sys.stdin.buffer.readline()\n' +
                                      'sys.stdout.buffer.write(' + repr(response) + ')\n' +
                                      'sys.stdout.buffer.flush()\n')
                executable.chmod(0o700)
                reader = module.GitObjectBatch(self.repo, environment, diagnostics, time.monotonic() + 2)
                with self.subTest(response_size=len(response)), self.assertRaises(module.ScanError):
                    with reader:
                        reader.get(object_id, b'tree', 32)
                self.assertIsNotNone(reader.process.poll(), 'Always reap the Git subprocess')
            executable.write_text('#!' + sys.executable + '\nimport sys,time\n' +
                                  'sys.stdin.buffer.readline()\ntime.sleep(60)\n')
            reader = module.GitObjectBatch(self.repo, environment, diagnostics, time.monotonic() + 0.05)
            with self.assertRaises(module.ScanError), reader:
                reader.get(object_id, b'tree', 32)
            self.assertIsNotNone(reader.process.poll(), 'Deadline failure must terminate the process')

    def test_batch_reader_allows_clean_shutdown_within_its_original_deadline(self):
        spec = importlib.util.spec_from_file_location('batch_shutdown', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        binary = self.root / 'shutdown-bin'
        binary.mkdir()
        executable = binary / 'git'
        object_id = b'a' * 40
        executable.write_text('#!' + sys.executable + '\nimport sys,time\n' +
                              'sys.stdin.buffer.readline()\n' +
                              'sys.stdout.buffer.write(' + repr(object_id + b' tree 0\n\n') + ')\n' +
                              'sys.stdout.buffer.flush()\n' +
                              'sys.stdin.buffer.read()\ntime.sleep(1.2)\n')
        executable.chmod(0o700)
        environment = {**os.environ, 'PATH': str(binary) + os.pathsep + os.defpath}
        with open(os.devnull, 'wb') as diagnostics:
            reader = module.GitObjectBatch(self.repo, environment, diagnostics, time.monotonic() + 4)
            with reader:
                self.assertEqual(reader.get(object_id, b'tree', 32), b'')
            self.assertEqual(reader.process.poll(), 0)

    def test_private_path_reachable_only_from_a_tree_tag_is_rejected(self):
        # Git tags can reference trees without a commit. A commit-root-only walk
        # must not omit their paths even when the blob contains no known secret.
        blob = subprocess.run(['git', '-C', str(self.repo), 'hash-object', '-w', '--stdin'],
                              input=b'Harmless synthetic confidential plan', check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.strip()
        tree = subprocess.run(['git', '-C', str(self.repo), 'mktree'],
                              input=b'100644 blob ' + blob + b'\ttree-only.tfplan\n', check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.strip()
        self.git('tag', '-a', 'tree-tag', tree.decode('ascii'), '-m', 'Synthetic tree tag')
        self.git('tag', '-a', 'nested-tree-tag', 'tree-tag', '-m', 'Nested synthetic tree tag')
        result = self.scan()
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stdout, r'private_artifacts=[1-9]')
        self.assertIn('findings=0', result.stdout)

    def test_deleted_unmerged_archive_state_fails_without_a_secret_match(self):
        self.git('checkout', '-qb', 'unmerged-private-history')
        self.commit('ordinary.bin', self.archive({'nested.bin': self.archive({'terraform.tfstate': b'{"confidential": "synthetic"}'})}))
        self.git('rm', '-q', 'ordinary.bin')
        self.git('commit', '-qm', 'Delete historical archive')
        self.git('checkout', '-q', 'main')
        result = self.scan()
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stdout, r'private_artifacts=[1-9]')
        self.assertIn('findings=0', result.stdout)

    def test_historical_archives_cannot_silently_exceed_scan_bounds(self):
        self.commit('old-bundle.bin', b'PK\x03\x04' + SENTINEL.encode())
        self.git('rm', '-q', 'old-bundle.bin')
        self.git('commit', '-qm', 'Delete malformed synthetic archive')
        result = self.scan()
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stdout, r'errors=[1-9]')

    def test_malformed_unsupported_oversized_and_deep_archives_fail_closed(self):
        deep = self.archive({'public.txt': b'public'})
        for _ in range(3):
            deep = self.archive({'nested.bin': deep})
        for content in [b'PK\x03\x04' + SENTINEL.encode(), b'7z\xbc\xaf\x27\x1c' + b'data',
                self.archive({'large.txt': b'x' * (64 * 1024 * 1024 + 1)}), deep,
                self.archive({'../outside.txt': b'data'})]:
            with self.subTest(size=len(content)):
                self.commit('bundle.bin', content)
                result = self.scan()
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stdout, r'errors=[1-9]')
                # Do not let an earlier malformed blob make later cases pass:
                # each archive must independently fail the full-history check.
                self.git('reset', '--hard', 'HEAD^')

    def test_workflow_downloads_as_runner_and_drops_privilege_before_repository_code(self):
        workflow = Path(__file__).resolve().parents[1] / 'workflows/secret-scan.yml'
        parsed = subprocess.run(['ruby', '-ryaml', '-rjson', '-e',
            'print JSON.generate(YAML.load_file(ARGV[0]))', str(workflow)],
            capture_output=True, text=True)
        self.assertEqual(parsed.returncode, 0, 'Secret scan workflow must exist and parse')
        data = json.loads(parsed.stdout)
        self.assertEqual(data['permissions'], {'contents': 'read'})
        triggers = data.get('on', data.get('true', {}))
        self.assertIn('pull_request', triggers)
        self.assertNotIn('pull_request_target', triggers)
        job = data['jobs']['secret-scan']
        self.assertEqual(job['runs-on'], 'ubuntu-latest')
        checkout = job['steps'][0]
        self.assertEqual(checkout['with']['fetch-depth'], 0)
        self.assertFalse(checkout['with']['persist-credentials'])
        commands = '\n'.join(step.get('run', '') for step in job['steps'])
        privileged = [line.strip() for line in commands.splitlines() if 'sudo ' in line]
        self.assertEqual(len(privileged), 1)
        self.assertTrue(privileged[0].startswith('sudo /usr/bin/unshare --net -- /usr/bin/setpriv '))
        self.assertIn('--reuid="$scan_uid" --regid="$scan_gid"', commands)
        self.assertIn('--clear-groups --bounding-set=-all --inh-caps=-all --ambient-caps=-all', commands)
        self.assertIn('--no-new-privs -- /usr/bin/env -i', commands)
        self.assertIn('12050095c8063bf4d34f9f6cbce6ba9fa8d0deea9d503d0570364feba093658e', commands)
        self.assertNotIn('${{ secrets.', commands)
        self.assertNotIn('id-token:', commands)
        self.assertNotIn('pull_request_target', commands)
        # Both scanners execute only after the same capability, environment and
        # network boundary, preserving the local publication guard's policy.
        self.assertIn('/bin/bash --noprofile --norc -c', commands)
        self.assertIn('/bin/bash "$1/scripts/scan-secrets.sh" HEAD', commands)
        self.assertLess(commands.index('--no-new-privs'), commands.index('/usr/bin/python3 "$1/'))
        self.assertLess(commands.index('/usr/bin/python3 "$1/'), commands.index('/bin/bash "$1/scripts/scan-secrets.sh" HEAD'))

    @unittest.skipUnless(os.environ.get('REPOSITORY_SECRET_SCAN_REAL'),
                         'Set REPOSITORY_SECRET_SCAN_REAL for offline scanner integration')
    def test_real_scanner_finds_deleted_archived_credentials_on_an_unmerged_branch(self):
        scanner = shutil.which('trufflehog')
        self.assertIsNotNone(scanner)
        self.git('checkout', '-qb', 'unmerged-history')
        # Synthetic detector fixture: no live credential and no network verification.
        credential = ('aws_access_key_id = AKIA' + 'QWERTYUIOPASDFGH' + '\n' +
                      'aws_secret_access_key = ' + 'aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7b' + '\n')
        self.commit('public-bundle.bin', self.archive({'nested.bin': self.archive({'fixture.bin': credential.encode()})}))
        self.git('rm', '-q', 'public-bundle.bin')
        self.git('commit', '-qm', 'Delete archived synthetic credential')
        self.git('checkout', '-q', 'main')
        if sys.platform == 'darwin':
            launcher = ['/usr/bin/sandbox-exec', '-p', '(version 1)(allow default)(deny network*)']
        else:
            self.fail('Real integration requires a caller-provided offline sandbox on this platform')
        result = self.scan(scanner, launcher)
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stdout, r'findings=[1-9]')
        self.assertIn('errors=0', result.stdout)


if __name__ == '__main__':
    unittest.main()
