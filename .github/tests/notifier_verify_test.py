"""Exercise the real confidential shell gates with local failing tools."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class NotifierExitStatusTests(unittest.TestCase):
    def test_every_required_verification_failure_stops_the_gate(self):
        for failure in ("fetch", "inspect", "trivy-version", "syft-version", "versions", "trivy-scan", "govulncheck", "syft-scan", "reports"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                tools = root / "bin"
                tools.mkdir()
                script = '''#!/bin/bash
step=""
case "${0##*/}:$1" in
  python3:-) step=versions; cat >/dev/null ;;
  python3:*) step="$2" ;;
  trivy:--version) step=trivy-version ;;
  trivy:image) step=trivy-scan ;;
  syft:version) step=syft-version ;;
  syft:scan) step=syft-scan ;;
  govulncheck:*) step=govulncheck; printf '%s\\n' '{"config":{"scanner_version":"v1.11.0"}}' '{"SBOM":{"modules":[]}}' ;;
esac
echo "$step" >> "$RUNNER_TEMP/invocations"
if [[ "$step" == "$FAIL_STEP" ]]; then exit 23; fi
if [[ "$step" == reports ]]; then touch "$RUNNER_TEMP/verified.json"; fi
exit 0
'''
                for tool in ("python3", "trivy", "syft", "govulncheck"):
                    path = tools / tool
                    path.write_text(script)
                    path.chmod(0o700)
                env = dict(os.environ, PATH=str(tools) + ":/usr/bin:/bin", RUNNER_TEMP=str(root), GITHUB_WORKSPACE=str(ROOT), TF_PLAN_FILE=str(root / "plan"), FAIL_STEP=failure)
                result = subprocess.run(["bash", str(ROOT / ".github/scripts/notifier-verify.sh")], env=env, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(result.returncode, 0, f"{failure} failure was discarded")
                self.assertFalse((root / "verified.json").exists(), "report parsing ran after an earlier required failure")
                calls = (root / "invocations").read_text().splitlines()
                self.assertEqual(calls[-1], failure, calls)

    def test_first_verifier_install_failure_cannot_be_hidden_by_second_install(self):
        workflow = (ROOT / ".github/workflows/deploy-infra.yml").read_text()
        block = workflow.split("      - name: Install pinned notifier verification tools\n", 1)[1]
        block = block.split("        run: |\n", 1)[1].split("\n      - name:", 1)[0]
        block = re.sub(r"^          ", "", block, flags=re.MULTILINE)
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            tools = root / "bin"
            tools.mkdir()
            go = tools / "go"
            go.write_text('''#!/bin/bash
echo "$*" >> "$RUNNER_TEMP/go-invocations"
if [[ "$*" == *govulncheck* ]]; then exit 17; fi
exit 0
''')
            go.chmod(0o700)
            env = dict(os.environ, PATH=str(tools) + ":/usr/bin:/bin", RUNNER_TEMP=str(root), GITHUB_PATH=str(root / "path"))
            result = subprocess.run(["bash", "-c", block], env=env, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0, "first install failure was discarded")
            self.assertEqual(len((root / "go-invocations").read_text().splitlines()), 1)
            self.assertFalse((root / "path").exists(), "failed verifier directory was exposed to later steps")


if __name__ == "__main__":
    unittest.main()
