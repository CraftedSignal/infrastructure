import json
import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / '.github/scripts/configure-confidential-inputs.py'
WORKFLOW = (ROOT / '.github/workflows/deploy-infra.yml').read_text()


class ConfidentialTerraformInputsTest(unittest.TestCase):
    def run_config(self, visibility='public', scope='shared', job='terraform', **overrides):
        env = dict(os.environ, INPUT_VISIBILITY=visibility, INPUT_SCOPE=scope, INPUT_JOB=job,
                   OPERATOR_ACCESS_CIDRS='["192.0.2.0/24"]',
                   PROD_MASTER_AUTHORIZED_NETWORKS='[{"name":"private network","cidr":"198.51.100.0/24"}]',
                   BREAKGLASS_USER_EMAILS='["breakglass@example.test"]',
                   ARTIFACT_REGISTRY_READER_SERVICE_ACCOUNTS='["reader@example.test"]',
                   BREAKGLASS_ALERT_EMAIL='help@example.test', STATE_AUDIT_VERIFIED='true',
                   STATE_AUDIT_ORG_SINK_WRITER_IDENTITY='serviceAccount:audit@example.test',
                   DOWNLOADS_GITHUB_APP_ID='12345678', SLACK_WEBHOOK_TOKEN_REVISION='1')
        env.update(overrides)
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / 'environment'
            path.touch()
            env['GITHUB_ENV'] = str(path)
            result = subprocess.run(['python3', str(SCRIPT)], env=env, text=True, capture_output=True)
            return result, path.read_text()

    def test_public_masks_structured_values_before_export(self):
        result, environment = self.run_config()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('::add-mask::192.0.2.0/24\n', result.stdout)
        self.assertIn('::add-mask::198.51.100.0/24\n', result.stdout)
        self.assertIn('::add-mask::private network\n', result.stdout)
        self.assertIn('::add-mask::reader@example.test\n', result.stdout)
        self.assertIn('TF_VAR_state_audit_organization_sink_writer_identity<<', environment)
        self.assertTrue(all(line.startswith('::add-mask::') for line in result.stdout.splitlines()))

    def test_prod_uses_explicit_networks_and_preserves_revision_default(self):
        result, environment = self.run_config(scope='prod', job='terraform-prod')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('TF_VAR_slack_webhook_token_revision<<', environment)
        self.assertNotIn('::add-mask::1\n', result.stdout)
        self.assertNotIn('TF_VAR_state_audit_organization_sink_writer_identity<<', environment)
        self.assertIn("TF_VAR_slack_webhook_token_revision: ${{ vars.SLACK_WEBHOOK_TOKEN_REVISION || '1' }}", WORKFLOW)
        self.assertNotIn('secrets.PUBLIC_SLACK_WEBHOOK_TOKEN_REVISION', WORKFLOW)

    def test_mask_command_escapes_control_characters_and_percent(self):
        result, environment = self.run_config(BREAKGLASS_ALERT_EMAIL='a%25\n::warning::unsafe')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('::add-mask::a%2525%0A::warning::unsafe\n', result.stdout)
        self.assertNotIn('\n::warning::unsafe', result.stdout)
        self.assertIn('a%25\n::warning::unsafe', environment)

    def test_masks_json_escaped_derived_strings(self):
        value = json.dumps([{'name': 'secret\nnetwork', 'cidr': '198.51.100.0/24'}])
        result, _ = self.run_config(scope='prod', job='terraform-prod', PROD_MASTER_AUTHORIZED_NETWORKS=value)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('::add-mask::secret%0Anetwork\n', result.stdout)
        self.assertIn('::add-mask::secret\\nnetwork\n', result.stdout)

    def test_public_and_private_export_equivalent_inputs(self):
        for scope, job in [('shared', 'terraform'), ('prod', 'terraform-prod'), ('shared', 'drift'), ('prod', 'drift')]:
            with self.subTest(scope=scope, job=job):
                public, pub_env = self.run_config(scope=scope, job=job)
                private, private_env = self.run_config(visibility='private', scope=scope, job=job)
                self.assertEqual((public.returncode, private.returncode), (0, 0))
                def parse_env(data):
                    result = {}
                    lines = iter(data.splitlines())
                    for line in lines:
                        name, delimiter = line.split('<<', 1)
                        value = []
                        for line in lines:
                            if line == delimiter:
                                break
                            value.append(line)
                        result[name] = '\n'.join(value)
                    return result
                self.assertEqual(parse_env(pub_env), parse_env(private_env))

    def test_public_required_inputs_fail_without_export_or_secret_in_error(self):
        result, environment = self.run_config(OPERATOR_ACCESS_CIDRS='')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(environment, '')
        self.assertNotIn('reader@example.test', result.stderr)
        result, environment = self.run_config(scope='prod', job='terraform-prod', PROD_MASTER_AUTHORIZED_NETWORKS='')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(environment, '')

    def test_missing_verified_sink_fails_closed(self):
        result, environment = self.run_config(STATE_AUDIT_ORG_SINK_WRITER_IDENTITY='')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(environment, '')

    def test_private_empty_values_are_preserved(self):
        result, environment = self.run_config(visibility='private', OPERATOR_ACCESS_CIDRS='',
                                              STATE_AUDIT_ORG_SINK_WRITER_IDENTITY='')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertIn('OPERATOR_ACCESS_CIDRS<<', environment)
        self.assertIn('TF_VAR_state_audit_organization_sink_writer_identity<<', environment)

    def test_workflow_gates_private_and_public_steps_and_orders_masks_first(self):
        for job in ('terraform', 'terraform-prod', 'drift'):
            start = WORKFLOW.index('  '+job+':\n')
            end = WORKFLOW.find('\n  #', start + 1)
            part = WORKFLOW[start:end if end != -1 else None]
            self.assertLess(part.index('- name: Require current main'), part.index('- name: Configure private confidential Terraform inputs'))
            self.assertLess(part.index('- name: Configure public confidential Terraform inputs'), part.index('- name: Require retained IAM inputs' if job != 'terraform-prod' else '- name: Require production master authorized networks'))
            private = part.split('- name: Configure private confidential Terraform inputs', 1)[1].split('- name: Configure public confidential Terraform inputs', 1)[0]
            public = part.split('- name: Configure public confidential Terraform inputs', 1)[1].split('\n      - name:', 1)[0]
            self.assertIn('if: github.event.repository.private == true', private)
            self.assertIn('if: github.event.repository.private == false', public)
            input_name = 'PROD_MASTER_AUTHORIZED_NETWORKS' if job == 'terraform-prod' else 'OPERATOR_ACCESS_CIDRS'
            self.assertIn('vars.' + input_name, private)
            self.assertNotIn('vars.' + input_name, public)
            self.assertIn('secrets.PUBLIC_' + input_name, public)
            self.assertNotIn('TF_VAR_state_audit_organization_sink_writer_identity: ${{ vars.', part)


if __name__ == '__main__':
    unittest.main()
