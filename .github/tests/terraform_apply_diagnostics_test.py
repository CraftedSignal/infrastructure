"""Caller privacy contract: execute actual apply blocks with fake Terraform.

Predeclared failures: raw values/diagnostics leak, classifier partial output on
failure, exit replacement, success chatter, wrong plan/flags, permissive logs,
missed EXIT/signal cleanup, and bypassed current-main/notifier gates. This is a
local process replay; it never initializes Terraform or contacts any service.
"""
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / '.github/scripts/apply-terraform-plan.sh'
SECRET = 'SYNTHETIC_PRIVATE_APPLY_SECRET'
STATE = 'SYNTHETIC_PRIVATE_STATE_VALUE'


def workflow_block(scope, step):
    source = (ROOT / '.github/workflows/deploy-infra.yml').read_text()
    name = 'terraform' if scope == 'shared' else 'terraform-prod'
    section = source.split(f'  {name}:\n', 1)[1]
    if scope == 'shared':
        section = section.split('\n  terraform-prod:', 1)[0]
    else:
        section = section.split('\n  drift:', 1)[0]
    block = section.split('      - name: ' + step + '\n', 1)[1]
    block = block.split('        run: |\n', 1)[1].split('\n      - name:', 1)[0]
    return re.sub(r'^          ', '', block, flags=re.MULTILINE)


class TerraformApplyDiagnosticsTest(unittest.TestCase):
    def fixture(self, directory, scope, rc=23, lines=None, stderr=None, classifier_failure=False):
        root = Path(directory)
        tools = root / 'bin'
        tools.mkdir()
        plan = root / (scope + ' saved plan.tfplan')
        plan.write_bytes(b'SYNTHETIC_SAVED_PLAN_ONLY')
        raw = root / 'private-input.jsonl'
        raw.write_text(lines if lines is not None else json.dumps({
            'type': 'diagnostic', 'diagnostic': {
                'severity': 'error', 'summary': SECRET,
                'detail': "Error 403: Permission 'secretmanager.secrets.get' denied " + STATE,
                'address': 'google_secret_manager_secret.' + SECRET,
                'snippet': {'context': SECRET, 'code': STATE}}}) + '\n')
        err = root / 'private-input.stderr'
        err.write_text(stderr if stderr is not None else SECRET + ' stderr ' + STATE)
        terraform = tools / 'terraform'
        terraform.write_text('#!' + sys.executable + '\n' + '''import json,os,signal,stat,sys,time
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP'])
record={'argv':sys.argv[1:],'cwd':os.getcwd(),'stdout_mode':stat.S_IMODE(os.fstat(1).st_mode),'stderr_mode':stat.S_IMODE(os.fstat(2).st_mode),'separate_streams':os.fstat(1).st_ino!=os.fstat(2).st_ino}
with (root/'terraform-calls').open('a') as f:f.write(json.dumps(record)+'\\n')
sys.stdout.buffer.write(Path(os.environ['RAW_STDOUT']).read_bytes());sys.stdout.flush()
sys.stderr.buffer.write(Path(os.environ['RAW_STDERR']).read_bytes());sys.stderr.flush()
if os.environ.get('BLOCK')=='true':
 (root/'started').touch()
 time.sleep(20)
raise SystemExit(int(os.environ['TF_RC']))
''')
        terraform.chmod(0o700)
        gh = tools / 'gh'
        gh.write_text('#!/bin/bash\nprintf "%s\\n" "${CURRENT_MAIN:-$GITHUB_SHA}"\n')
        gh.chmod(0o700)
        python = tools / 'python3'
        python.write_text('#!' + sys.executable + '\n' + '''import os,sys
from pathlib import Path
if len(sys.argv)>1 and Path(sys.argv[1]).name=='classify-terraform-plan.py':
 with (Path(os.environ['RUNNER_TEMP'])/'classifier-calls').open('a') as f:f.write('classifier\\n')
 if os.environ.get('CLASSIFIER_FAILURE')=='true':
  print('SYNTHETIC_PRIVATE_APPLY_SECRET partial-classifier-stdout')
  print('SYNTHETIC_PRIVATE_STATE_VALUE partial-classifier-stderr',file=sys.stderr)
  raise SystemExit(62)
os.execv(os.environ['REAL_PYTHON'],[os.environ['REAL_PYTHON']]+sys.argv[1:])
''')
        python.chmod(0o700)
        show = root / 'plan.json'
        release = json.loads((ROOT / '.github/releases/notifier-8e5ce59.json').read_text())
        notifier = {'template': [{'containers': [{'image': release['image'] + '@' + release['digest']}]}]}
        show.write_text(json.dumps({'format_version': '1.2', 'complete': True, 'applyable': True,
                                    'errored': False, 'resource_changes': [{
                                        'address': 'module.feed_notifier.google_cloud_run_v2_service.notifier',
                                        'type': 'google_cloud_run_v2_service', 'mode': 'managed',
                                        'provider_name': 'registry.terraform.io/hashicorp/google',
                                        'change': {'actions': ['no-op'], 'before': notifier, 'after': notifier,
                                                   'after_unknown': {}, 'replace_paths': []}}]}))
        env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'],
                   RUNNER_TEMP=str(root), GITHUB_WORKSPACE=str(ROOT), TF_PLAN_FILE=str(plan),
                   TF_PLAN_JSON_FILE=str(show), RAW_STDOUT=str(raw), RAW_STDERR=str(err),
                   REAL_PYTHON=sys.executable, TF_RC=str(rc),
                   CLASSIFIER_FAILURE='true' if classifier_failure else 'false',
                   GITHUB_SHA='a' * 40, GITHUB_REPOSITORY='CraftedSignal/infrastructure',
                   GH_TOKEN='synthetic-token', NOTIFIER_REQUIRED='false', DEPLOYMENT_SCOPE='full')
        env.pop('EXPECTED_REVISION', None)
        return root, plan, env

    def assert_private(self, result, root):
        self.assertNotIn(SECRET, result.stdout + result.stderr)
        self.assertNotIn(STATE, result.stdout + result.stderr)
        self.assertFalse(list(root.glob('*-apply-json.*')), 'JSON log survived helper exit')
        self.assertFalse(list(root.glob('*-apply-stderr.*')), 'stderr log survived helper exit')

    def test_both_real_apply_callers_classify_failure_and_keep_original_status_and_saved_plan(self):
        for scope in ('shared', 'prod'):
            with self.subTest(scope=scope), tempfile.TemporaryDirectory() as directory:
                root, plan, env = self.fixture(directory, scope)
                result = subprocess.run(['bash', '-c', workflow_block(scope, 'Terraform Apply')],
                                        env=env, capture_output=True, text=True, timeout=10)
                self.assertEqual(23, result.returncode)
                self.assert_private(result, root)
                report = json.loads(next(line for line in result.stdout.splitlines() if line.startswith('{')))
                self.assertEqual(23, report['exit_code'])
                self.assertEqual({'permission_denied': 1}, report['diagnostic_categories'])
                self.assertEqual(['secretmanager.secrets.get'], report['allowlisted_permissions'])
                calls = [json.loads(line) for line in (root / 'terraform-calls').read_text().splitlines()]
                self.assertEqual(1, len(calls), 'apply must not be retried')
                self.assertEqual(['apply', '-json', '-auto-approve', '-input=false', '-lock-timeout=5m', str(plan)], calls[0]['argv'])
                self.assertEqual(0o600, calls[0]['stdout_mode'])
                self.assertEqual(0o600, calls[0]['stderr_mode'])
                self.assertTrue(calls[0]['separate_streams'])
                self.assertEqual(b'SYNTHETIC_SAVED_PLAN_ONLY', plan.read_bytes())

    def test_success_emits_no_raw_json_stderr_or_classifier_output(self):
        payload = json.dumps({'type': 'outputs', 'outputs': {'secret': {'value': SECRET, 'state': STATE}}})
        for scope in ('shared', 'prod'):
            with self.subTest(scope=scope), tempfile.TemporaryDirectory() as directory:
                root, _, env = self.fixture(directory, scope, rc=0, lines=payload)
                result = subprocess.run(['bash', '-c', workflow_block(scope, 'Terraform Apply')],
                                        env=env, capture_output=True, text=True, timeout=10)
                self.assertEqual(0, result.returncode)
                self.assertEqual('', result.stdout + result.stderr)
                self.assert_private(result, root)
                self.assertFalse((root / 'classifier-calls').exists())

    def test_malformed_diagnostics_and_state_output_never_become_public_text(self):
        records = [SECRET, json.dumps({'type': 'outputs', 'outputs': {'state': STATE}}),
                   json.dumps({'type': 'diagnostic', 'diagnostic': {'severity': 'error', 'summary': {'private': SECRET}}}),
                   json.dumps({'type': 'diagnostic', 'diagnostic': {'severity': 'error', 'summary': SECRET}})]
        with tempfile.TemporaryDirectory() as directory:
            root, _, env = self.fixture(directory, 'shared', rc=7, lines='\n'.join(records))
            result = subprocess.run(['bash', str(HELPER), 'shared'], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(7, result.returncode)
            self.assert_private(result, root)
            report = json.loads(next(line for line in result.stdout.splitlines() if line.startswith('{')))
            self.assertEqual(2, report['malformed_lines'])
            self.assertEqual(1, report['unclassified_errors'])

    def test_classifier_failure_buffers_both_streams_and_returns_terraform_status(self):
        with tempfile.TemporaryDirectory() as directory:
            root, _, env = self.fixture(directory, 'prod', classifier_failure=True)
            result = subprocess.run(['bash', str(HELPER), 'prod'], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(23, result.returncode)
            self.assert_private(result, root)
            self.assertIn('Terraform diagnostic classification unavailable', result.stdout)
            self.assertNotIn('partial-classifier', result.stdout + result.stderr)

    def test_distinct_terraform_statuses_are_not_replaced_by_classifier_or_cleanup(self):
        for rc in (1, 7, 127, 143):
            with self.subTest(rc=rc), tempfile.TemporaryDirectory() as directory:
                root, _, env = self.fixture(directory, 'shared', rc=rc)
                result = subprocess.run(['bash', str(HELPER), 'shared'], env=env, capture_output=True, text=True, timeout=10)
                self.assertEqual(rc, result.returncode)
                self.assert_private(result, root)

    def test_current_main_and_notifier_guards_still_stop_before_apply(self):
        for scope in ('shared', 'prod'):
            with self.subTest(scope=scope), tempfile.TemporaryDirectory() as directory:
                root, _, env = self.fixture(directory, scope)
                env['CURRENT_MAIN'] = 'b' * 40
                result = subprocess.run(['bash', '-c', workflow_block(scope, 'Terraform Apply')], env=env, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(0, result.returncode)
                self.assertFalse((root / 'terraform-calls').exists())
                self.assert_private(result, root)
        with tempfile.TemporaryDirectory() as directory:
            root, _, env = self.fixture(directory, 'prod')
            env['NOTIFIER_REQUIRED'] = 'true'
            result = subprocess.run(['bash', '-c', workflow_block('prod', 'Terraform Apply')], env=env, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(0, result.returncode)
            self.assertFalse((root / 'terraform-calls').exists())
            self.assert_private(result, root)

    def test_signal_trap_removes_both_private_streams(self):
        self.assertTrue(HELPER.is_file(), 'shared apply helper missing')
        with tempfile.TemporaryDirectory() as directory:
            root, _, env = self.fixture(directory, 'shared')
            env['BLOCK'] = 'true'
            process = subprocess.Popen(['bash', str(HELPER), 'shared'], env=env, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, text=True, start_new_session=True)
            try:
                deadline = time.monotonic() + 3
                while not (root / 'started').exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue((root / 'started').exists())
                os.killpg(process.pid, signal.SIGTERM)
                out, err = process.communicate(timeout=5)
                self.assertEqual(143, process.returncode)
                self.assert_private(subprocess.CompletedProcess([], process.returncode, out, err), root)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.communicate(timeout=3)

    def test_always_cleanup_removes_both_stream_prefixes_without_setup_or_unrelated_deletion(self):
        for scope in ('shared', 'prod'):
            with self.subTest(scope=scope), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for name in (scope + '-apply-json.TEST', scope + '-apply-stderr.TEST'):
                    (root / name).write_text(SECRET)
                keep = root / 'unrelated'
                keep.write_text('keep')
                result = subprocess.run(['bash', '-u', '-c', workflow_block(scope, 'Remove confidential runner-local files')],
                                        env=dict(os.environ, RUNNER_TEMP=str(root)), capture_output=True, text=True, timeout=10)
                self.assertEqual(0, result.returncode)
                self.assertEqual('', result.stdout + result.stderr)
                self.assert_private(result, root)
                self.assertEqual('keep', keep.read_text())


if __name__ == '__main__':
    unittest.main()
