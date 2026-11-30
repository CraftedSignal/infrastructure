"""Exercise readiness decisions; only gcloud and Google HTTP are faked."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock


READ = {"iam.roles.get", "logging.sinks.get"}
WRITE = {"iam.roles.create", "iam.roles.update", "logging.sinks.create", "logging.sinks.update"}


class BootstrapReadinessTest(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[1] / "scripts/verify-breakglass-bootstrap.py"
        self.assertTrue(path.is_file(), "Missing actual-ADC bootstrap readiness helper")
        spec = importlib.util.spec_from_file_location("bootstrap_readiness", path)
        self.helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.helper)

    def test_bootstrap_requires_both_read_and_write_permissions(self):
        missing, unexpected = self.helper.evaluate(READ, "bootstrap")
        self.assertEqual(set(missing), WRITE)
        self.assertEqual(unexpected, [])
        self.assertEqual(self.helper.evaluate(READ | WRITE, "bootstrap"), ([], []))

    def test_steady_state_requires_reads_and_rejects_remaining_write_authority(self):
        self.assertEqual(self.helper.evaluate(READ, "steady"), ([], []))
        missing, unexpected = self.helper.evaluate({"iam.roles.get", "logging.sinks.create"}, "steady")
        self.assertEqual(missing, ["logging.sinks.get"])
        self.assertEqual(unexpected, ["logging.sinks.create"])

    def test_probe_uses_actual_adc_and_requests_only_the_reviewed_permissions(self):
        configuration = SimpleNamespace(returncode=0, stdout="(unset)\n", stderr="")
        result = SimpleNamespace(returncode=0, stdout="fixture-token\n", stderr="")
        response = io.BytesIO(json.dumps({"permissions": sorted(READ | WRITE)}).encode())
        with mock.patch.object(self.helper.subprocess, "run", side_effect=[configuration, result]) as run, \
                mock.patch.object(self.helper.urllib.request, "urlopen", return_value=response) as request, \
                mock.patch.object(self.helper.time, "monotonic", return_value=0):
            self.assertEqual(self.helper.probe("123456789", 100), READ | WRITE)
        self.assertEqual(run.call_args.args[0], ["gcloud", "auth", "application-default", "print-access-token"])
        sent = request.call_args.args[0]
        self.assertEqual(sent.full_url, "https://cloudresourcemanager.googleapis.com/v3/organizations/123456789:testIamPermissions")
        self.assertEqual(sent.get_method(), "POST")
        self.assertEqual(sent.get_header("Authorization"), "Bearer fixture-token")
        self.assertEqual(set(json.loads(sent.data)["permissions"]), READ | WRITE)

    def test_propagation_is_verified_by_a_later_probe_not_by_sleep(self):
        output = io.StringIO()
        with mock.patch.object(self.helper, "probe", side_effect=[READ, READ | WRITE]) as probe, \
                mock.patch.object(self.helper.time, "monotonic", return_value=0), \
                mock.patch.object(self.helper.time, "sleep"), contextlib.redirect_stdout(output):
            self.assertEqual(self.helper.wait("123456789", "bootstrap", 30), 0)
        self.assertEqual(probe.call_count, 2)
        self.assertIn("verified", output.getvalue())

    def test_timeout_does_not_accept_an_unremoved_write_role(self):
        output = io.StringIO()
        with mock.patch.object(self.helper, "probe", return_value=READ | {"iam.roles.create"}) as probe, \
                mock.patch.object(self.helper.time, "monotonic", side_effect=[0, 2]), \
                mock.patch.object(self.helper.time, "sleep") as sleep, contextlib.redirect_stdout(output):
            self.assertEqual(self.helper.wait("123456789", "steady", 1), 1)
        self.assertEqual(probe.call_count, 1)
        sleep.assert_not_called()
        self.assertIn("iam.roles.create", output.getvalue())

    def test_failed_adc_is_not_retried_or_disclosed(self):
        configuration = SimpleNamespace(returncode=0, stdout="", stderr="")
        result = SimpleNamespace(returncode=1, stdout="fixture-token", stderr="sensitive credential detail")
        output = io.StringIO()
        with mock.patch.object(self.helper.subprocess, "run", side_effect=[configuration, result]), \
                mock.patch.object(self.helper.urllib.request, "urlopen") as request, \
                contextlib.redirect_stdout(output):
            self.assertEqual(self.helper.main(["--org-id", "123456789", "--phase", "bootstrap", "--timeout-seconds", "1"]), 1)
        request.assert_not_called()
        self.assertNotIn("fixture-token", output.getvalue())
        self.assertNotIn("sensitive credential detail", output.getvalue())

    def test_invalid_organization_and_unbounded_wait_fail_before_credentials(self):
        for args in [
            ["--org-id", "123/other", "--phase", "bootstrap"],
            ["--org-id", "123456789", "--phase", "steady", "--timeout-seconds", "601"],
        ]:
            with self.subTest(args=args), mock.patch.object(self.helper.subprocess, "run") as run, \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                self.helper.main(args)
            self.assertEqual(error.exception.code, 2)
            run.assert_not_called()

    def test_provider_credential_override_cannot_be_mistaken_for_adc_readiness(self):
        output = io.StringIO()
        result = SimpleNamespace(returncode=1, stdout="", stderr="")
        with mock.patch.dict(os.environ, {"GOOGLE_OAUTH_ACCESS_TOKEN": "other-identity-secret"}), \
                mock.patch.object(self.helper.subprocess, "run", return_value=result) as run, \
                contextlib.redirect_stdout(output):
            self.assertEqual(self.helper.main(["--org-id", "123456789", "--phase", "bootstrap"]), 1)
        run.assert_not_called()
        self.assertIn("credential overrides", output.getvalue())
        self.assertNotIn("other-identity-secret", output.getvalue())

    def test_persisted_impersonation_cannot_verify_either_readiness_phase(self):
        for phase in ["bootstrap", "steady"]:
            with self.subTest(phase=phase):
                output = io.StringIO()
                commands = []

                def gcloud(command, **kwargs):
                    commands.append(command)
                    value = "other-identity@example.invalid" if "config" in command else "fixture-token"
                    return SimpleNamespace(returncode=0, stdout=value, stderr="")

                response = io.BytesIO(json.dumps({"permissions": sorted(READ | WRITE if phase == "bootstrap" else READ)}).encode())
                with mock.patch.dict(os.environ, {}, clear=True), \
                        mock.patch.object(self.helper.subprocess, "run", side_effect=gcloud), \
                        mock.patch.object(self.helper.urllib.request, "urlopen", return_value=response) as request, \
                        contextlib.redirect_stdout(output):
                    self.assertEqual(self.helper.main(["--org-id", "123456789", "--phase", phase]), 1)
                self.assertFalse(any("print-access-token" in command for command in commands))
                request.assert_not_called()
                self.assertIn("impersonation", output.getvalue())
                self.assertNotIn("other-identity@example.invalid", output.getvalue())

    def test_unreadable_effective_configuration_fails_before_token_issuance(self):
        for failure in [
            SimpleNamespace(returncode=1, stdout="sensitive detail", stderr="sensitive detail"),
            self.helper.subprocess.TimeoutExpired("gcloud", 1),
        ]:
            with self.subTest(failure=type(failure).__name__):
                output = io.StringIO()
                commands = []

                def gcloud(command, **kwargs):
                    commands.append(command)
                    if "config" in command:
                        if isinstance(failure, Exception):
                            raise failure
                        return failure
                    return SimpleNamespace(returncode=0, stdout="fixture-token", stderr="")

                response = io.BytesIO(json.dumps({"permissions": sorted(READ | WRITE)}).encode())
                with mock.patch.dict(os.environ, {}, clear=True), \
                        mock.patch.object(self.helper.subprocess, "run", side_effect=gcloud), \
                        mock.patch.object(self.helper.urllib.request, "urlopen", return_value=response) as request, \
                        contextlib.redirect_stdout(output):
                    self.assertEqual(self.helper.main(["--org-id", "123456789", "--phase", "bootstrap"]), 1)
                self.assertFalse(any("print-access-token" in command for command in commands))
                request.assert_not_called()
                self.assertNotIn("fixture-token", output.getvalue())
                self.assertNotIn("sensitive detail", output.getvalue())


if __name__ == "__main__":
    unittest.main()
