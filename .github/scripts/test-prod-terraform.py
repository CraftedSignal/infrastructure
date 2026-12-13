#!/usr/bin/env python3
"""Run production Terraform mock tests in an isolated tracked-source copy."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
OVERRIDE = '''# Generated only in a disposable test copy, never production source.
module "ephemeral_inputs" {
  source = "../../test-fixtures/ephemeral-inputs"
}
'''


def prepare_workspace(root, destination):
    files = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z']).split(b'\0')
    for raw in files:
        if not raw:
            continue
        relative = Path(os.fsdecode(raw))
        source = root / relative
        if relative.is_absolute() or '..' in relative.parts or source.is_symlink():
            raise ValueError('Unsafe tracked source path')
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    override = destination / 'terraform/environments/prod/zz_ci_override.tf'
    override.write_text(OVERRIDE)


def test_environment(destination, original):
    env = {key: value for key, value in original.items()
           if not key.startswith(('GOOGLE_', 'CLOUDSDK_', 'GCLOUD_', 'TF_'))}
    # Real provider authentication must fail instead of using operator ADC.
    env['GOOGLE_APPLICATION_CREDENTIALS'] = str(destination / 'credentials-must-not-exist.json')
    env['TF_IN_AUTOMATION'] = 'true'
    # Mock tests deliberately select no public control-plane IP clients.
    env['TF_VAR_authorized_networks'] = '[]'
    env['TF_VAR_billing_account_id'] = 'ABCDEF-123456-ABCDEF'
    env['TF_VAR_billing_budget_id'] = '00000000-0000-0000-0000-000000000001'
    return env


def main():
    with tempfile.TemporaryDirectory(prefix='terraform-prod-mock-') as temporary:
        destination = Path(temporary)
        prepare_workspace(ROOT, destination)
        prod = destination / 'terraform/environments/prod'
        env = test_environment(destination, os.environ)
        subprocess.run(['terraform', 'init', '-backend=false', '-input=false', '-lockfile=readonly'],
                       cwd=prod, env=env, check=True)
        subprocess.run(['terraform', 'test', '-no-color'], cwd=prod, env=env, check=True)


if __name__ == '__main__':
    main()
