import importlib.util
import os
import re
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/test-prod-terraform.py'


class ProdTerraformRunnerTest(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location('prod_terraform_runner', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_staging_copies_tracked_working_tree_only_and_overrides_ephemeral_inputs(self):
        module = self.load()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'source'
            root.mkdir()
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            prod = root / 'terraform/environments/prod'
            prod.mkdir(parents=True)
            (prod / 'main.tf').write_text('module "ephemeral_inputs" { source = "../../modules/ephemeral_inputs" }\n')
            (root / 'tracked.txt').write_text('latest working content')
            (root / 'tracked.txt').chmod(0o755)
            (root / 'private.auto.tfvars').write_text('local-only')
            subprocess.run(['git', '-C', str(root), 'add', 'terraform', 'tracked.txt'], check=True)
            destination = Path(directory) / 'test'
            module.prepare_workspace(root, destination)
            self.assertEqual('latest working content', (destination / 'tracked.txt').read_text())
            self.assertTrue((destination / 'tracked.txt').stat().st_mode & 0o100)
            self.assertFalse((destination / 'private.auto.tfvars').exists())
            self.assertEqual((prod / 'main.tf').read_text(), (destination / 'terraform/environments/prod/main.tf').read_text())
            override = (destination / 'terraform/environments/prod/zz_ci_override.tf').read_text()
            self.assertIn('module "ephemeral_inputs"', override)
            self.assertIn('test-fixtures/ephemeral-inputs', override)
            self.assertFalse((prod / 'zz_ci_override.tf').exists())

    def test_production_networks_must_be_explicit_for_real_plans(self):
        root = SCRIPT.parents[2]
        source = (root / 'terraform/environments/prod/variables.tf').read_text()
        block = re.search(r'variable "authorized_networks" \{(.*?)^\}', source, re.M | re.S).group(1)
        self.assertNotRegex(block, r'^\s*default\s*=', 'A local plan must not silently erase existing operator networks')
        env = self.load().test_environment(Path('/unused'), {'PATH': os.environ.get('PATH', '')})
        self.assertEqual('[]', env['TF_VAR_authorized_networks'], 'Mock tests should opt into an empty network list')

    def test_test_environment_does_not_inherit_google_credentials(self):
        module = self.load()
        with tempfile.TemporaryDirectory() as directory:
            env = module.test_environment(Path(directory), {'GOOGLE_OAUTH_ACCESS_TOKEN': 'credential',
                                                            'GOOGLE_CREDENTIALS': 'credential',
                                                            'CLOUDSDK_AUTH_ACCESS_TOKEN': 'credential',
                                                            'PATH': os.environ.get('PATH', '')})
            self.assertNotIn('GOOGLE_OAUTH_ACCESS_TOKEN', env)
            self.assertNotIn('GOOGLE_CREDENTIALS', env)
            self.assertNotIn('CLOUDSDK_AUTH_ACCESS_TOKEN', env)
            self.assertFalse(Path(env['GOOGLE_APPLICATION_CREDENTIALS']).exists())


if __name__ == '__main__':
    unittest.main()
