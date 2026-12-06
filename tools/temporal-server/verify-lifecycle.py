#!/usr/bin/env python3
"""Check real CLI lifecycle streams and error exits in an isolated SQLite container."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time
import uuid


TEMPLATE_MESSAGE = "Processing config file as template; filename=lifecycle.yaml"
STOPPED_MESSAGE = "All services are stopped."


def podman(*arguments, check=True, timeout=60):
    return subprocess.run(["podman", *arguments], capture_output=True, text=True,
                          check=check, timeout=timeout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("prepared_directory", type=Path)
    parser.add_argument("--machine", help="Start an existing stopped Podman VM and restore its state")
    args = parser.parse_args()
    archive = args.archive.resolve()
    evidence = json.loads(archive.with_suffix(".json").read_text())
    target = evidence["target"]
    started_machine = False
    container = "temporal-lifecycle-" + uuid.uuid4().hex
    results = {}
    failures = []
    try:
        if args.machine:
            info = json.loads(podman("machine", "inspect", args.machine).stdout)[0]
            if info["State"] == "stopped":
                subprocess.run(["podman", "machine", "start", args.machine], check=True, timeout=60)
                started_machine = True
            elif info["State"] != "running":
                raise RuntimeError(f"Unexpected Podman machine state: {info['State']}")
        podman("load", "--input", str(archive))
        with tempfile.TemporaryDirectory(prefix="temporal-lifecycle-") as temporary:
            fixtures = Path(temporary)
            original = (args.prepared_directory / "server/config/development-sqlite.yaml").read_text()
            config = "# enable-template\n" + original.replace(
                'filepath: "config/dynamicconfig/development-sql.yaml"',
                'filepath: "/fixtures/dynamic.yaml"',
            )
            (fixtures / "lifecycle.yaml").write_text(config)
            (fixtures / "dynamic.yaml").write_text("{}\n")
            (fixtures / "malformed.yaml").write_text("# enable-template\nlog: [invalid yaml\n")
            common = ["--platform", "linux/amd64", "--network", "none", "--volume",
                      f"{fixtures}:/fixtures:ro", "--entrypoint", "/usr/local/bin/temporal-server"]
            podman("run", "--detach", "--name", container, *common, target,
                   "--allow-no-auth", "--config-file", "/fixtures/lifecycle.yaml", "start")
            ready = False
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                state = json.loads(podman("inspect", container).stdout)[0]["State"]
                if not state["Running"]:
                    break
                sockets = podman("exec", container, "/bin/netstat", "-ltn", check=False)
                if "127.0.0.1:7233" in sockets.stdout and "LISTEN" in sockets.stdout:
                    ready = True
                    break
                time.sleep(0.25)
            if ready:
                podman("stop", "--time", "45", container)
            logs = podman("logs", container)
            state = json.loads(podman("inspect", container).stdout)[0]["State"]
            archive.with_suffix(".lifecycle-stdout.log").write_text(logs.stdout)
            archive.with_suffix(".lifecycle-stderr.log").write_text(logs.stderr)
            results["graceful_stop"] = {
                "ready": ready, "exit_code": state["ExitCode"],
                "template_on_stdout": TEMPLATE_MESSAGE in logs.stdout,
                "stopped_on_stdout": STOPPED_MESSAGE in logs.stdout,
                "stderr_empty": not logs.stderr,
            }
            normal = results["graceful_stop"]
            if not (ready and normal["exit_code"] == 0 and normal["template_on_stdout"]
                    and normal["stopped_on_stdout"] and normal["stderr_empty"]):
                failures.append("normal startup/shutdown must exit 0 with progress only on stdout")
            for name, arguments, message, template_expected in [
                ("malformed_config", ["--config-file", "/fixtures/malformed.yaml", "start"],
                 "Unable to load configuration:", True),
                ("cli_error", ["start", "unexpected-positional-argument"],
                 "ERROR: start command doesn't support arguments.", False),
            ]:
                case_container = container + "-" + name
                try:
                    outcome = podman("run", "--rm", "--name", case_container, *common,
                                     target, *arguments, check=False, timeout=30)
                except subprocess.TimeoutExpired:
                    results[name] = {"timed_out": True}
                    failures.append(f"{name} did not terminate within 30 seconds")
                    continue
                finally:
                    podman("rm", "--force", case_container, check=False)
                archive.with_suffix(f".{name}-stdout.log").write_text(outcome.stdout)
                archive.with_suffix(f".{name}-stderr.log").write_text(outcome.stderr)
                progress = "Processing config file as template; filename=malformed.yaml"
                results[name] = {
                    "exit_code": outcome.returncode,
                    "error_on_stderr": message in outcome.stderr,
                    "error_absent_from_stdout": message not in outcome.stdout,
                    "progress_on_stdout": progress in outcome.stdout,
                    "progress_absent_from_stderr": progress not in outcome.stderr,
                }
                error = results[name]
                if not (error["exit_code"] == 1 and error["error_on_stderr"]
                        and error["error_absent_from_stdout"]
                        and error["progress_on_stdout"] == template_expected
                        and error["progress_absent_from_stderr"]):
                    failures.append(f"{name} must preserve its failing exit and stderr diagnostic")
        report = {"image_digest": evidence["image_digest"], "cases": results, "failures": failures}
        archive.with_suffix(".lifecycle.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(json.dumps(report, indent=2))
        if failures:
            raise RuntimeError("; ".join(failures))
    finally:
        try:
            podman("rm", "--force", container, check=False)
        finally:
            if started_machine:
                subprocess.run(["podman", "machine", "stop", args.machine], check=True, timeout=60)


if __name__ == "__main__":
    main()
