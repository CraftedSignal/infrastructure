# Temporal runtime corrections

This builds a small patchset on Temporal Server 1.32.2 and its existing Go SDK
1.44.0 dependency. Both upstream commits are checked before applying patches.
The runtime starts from the exact official server image already pinned by the
chart. The custom executable, signed Alpine package updates and their provenance
are layered onto that immutable base.

## Corrections

- History queue executions receive metadata storage before making child workflow
  RPCs. The returned workflow type and queue metadata can then propagate through
  the existing trailer interceptor.
- PostgreSQL namespace inserts use `ON CONFLICT DO NOTHING`, then translate zero
  inserted rows to `NamespaceAlreadyExists`. Concurrent initializers retain the
  existing namespace, and its uniqueness constraints remain intact. Other SQL
  errors still propagate. Tests check ID and name conflicts, unchanged row data,
  a usable transaction after a handled conflict, and a real NOT NULL failure.
- SDK heartbeat batching checks whether its invoker has closed before sending.
  Activity teardown drains the heartbeat invoker before canceling the local
  activity context. This fixes both a queued send after closure and cancellation
  of an already running heartbeat during successful activity completion.
  External cancellation and activity deadlines still apply. Draining can extend
  teardown until an in-flight heartbeat settles or its existing timeout expires.
- Release `craftedsignal.3` sends the template-processing progress message to a
  local stdout bootstrap logger and successful shutdown through the CLI's
  configured output writer. Configuration and server failures retain their
  failing exit codes and stderr diagnostics.

Release `craftedsignal.4` additionally pins `github.com/klauspost/compress` 1.20.2
to fix CVE-2026-116591 and the OpenTelemetry core, metrics, tracing and logs API
modules to 1.47.0 to fix CVE-2026-128085. The minimal wide-event attribute API
migration is backported from Temporal's official
[`7a50abf6` update](https://github.com/temporalio/temporal/commit/7a50abf6dd4f1c95d289d2113ca61a0ee330b26a).
It preserves emitted field names and types, including compact JSON strings.
It also uses the supported Go 1.26.12 security patch and `golang.org/x/net`
0.64.0 with its required module upgrades. These address the current Go HTTP,
IDNA and multipart advisories. The upstream commit and patch hash, local
compatibility patch hashes and selected module versions/checksums are recorded
in the prepared provenance. It retains the same Temporal and SDK commits,
database schema, runtime corrections and operating-system layer.
The two OTLP trace exporter modules use their minimum fixed 1.45.0 release for
CVE-2026-81870, with the three required OTLP/protobuf API module updates.

Release `craftedsignal.5` updates only the locked BusyBox, busybox-binsh and
ssl_client packages to Alpine 1.37.0-r35 for CVE-2026-38754 and
CVE-2026-124747. It retains the `.4` source corrections, Go toolchain and
dependency graph. The chart remains on the previously reviewed `.4` digest
until the `.5` archive is published, scanned and attested through the established
release path; local build output is verification evidence, not a production pin.

Release `craftedsignal.2` also uses Go 1.26.11 and pins `golang.org/x/net` 0.62.0.
Its required `x/crypto`, `x/sync`, `x/sys`, `x/term` and `x/text` upgrades are
recorded with both module and go.mod checksums in
`dependencies-security.lock.json`. The reviewed dependency patch is applied
before the local SDK replacement; preparation verifies the selected versions
and checksums.

`apk-packages.lock.json` pins packages from the official Alpine v3.24/main x86_64
repository by exact version, URL, size and SHA256: busybox, busybox-binsh and ssl_client 1.37.0-r35;
libcrypto3 and libssl3 3.5.10-r0; and zlib 1.4-r0. The installed package database
and package scripts remain present. Existing packages outside the lock must
retain their versions. These updates address the release scan findings without
vulnerability suppressions. The complete scan remains part of release evidence,
including any findings below the HIGH/CRITICAL deployment threshold.

These are source corrections, with failing regression tests demonstrated against
the pinned upstream sources. They do not require a database schema migration.
Ordinary upgrades should replace the patchset once the fixes are released
upstream; compare the source and rerun the regressions before removing it.

Upstream references:

- [History queue context](https://github.com/temporalio/temporal/blob/v1.32.2/service/history/queues/executable.go)
- [PostgreSQL namespace insert](https://github.com/temporalio/temporal/blob/v1.32.2/common/persistence/sql/sqlplugin/postgresql/namespace.go)
- [Namespace initialization](https://github.com/temporalio/temporal/blob/v1.32.2/common/persistence/metadata_manager.go)
- [SDK heartbeat and activity teardown](https://github.com/temporalio/sdk-go/blob/v1.44.0/internal/internal_task_handlers.go)

## Prepare, verify and build

Run from the infrastructure repository root. `prepare.py` requires an empty
destination and never changes the infrastructure checkout. Git, Python 3 and Go
are needed. Go automatically obtains the pinned 1.26.12 toolchain if necessary.
`build-os-layer.py` additionally requires Podman with Linux amd64 execution
support, including emulation on an ARM64 host.

```sh
python3 tools/temporal-server/prepare.py /tmp/temporal-patched-build
```

Start a dedicated local UTF8 PostgreSQL instance with a superuser named
`temporal`, trust authentication restricted to loopback, and a non-default port.
The persistence suites create and remove test databases. Then run:

```sh
POSTGRES_PORT=55439 bash tools/temporal-server/verify.sh /tmp/temporal-patched-build
cd /tmp/temporal-patched-build/sdk
GOTOOLCHAIN=go1.26.12 go test ./...
cd /tmp/temporal-patched-build/server
GOTOOLCHAIN=go1.26.12 GOMAXPROCS=4 make unit-test
GOTOOLCHAIN=go1.26.12 make lint-code GOLANGCI_LINT_FIX=false GOLANGCI_LINT_BASE_REV=HEAD
```

Use the pinned toolchain for checks as well as builds. An initial local Go 1.27
run failed SDK compressed-output/failure-encoding comparisons and a server
metric exemplar comparison; the original patchset passed the complete Go
1.26.10 suites. Verify the current release with the pinned 1.26.12 toolchain and the
updated dependency graph, including the SDK tests from the server module.

Run the SDK compatibility suite from the infrastructure repository root:

```sh
GOMAXPROCS=4 python3 tools/temporal-server/test-sdk-server-graph.py /tmp/temporal-patched-build
```

This uses the server's actual module graph and the race detector. One upstream
SDK test fixture constructs an internal worker directly with a zero activity
rate, bypassing normal public worker option defaults. That fixture times out
with the server's existing `x/time` 0.15.0 dependency; it also times out on the
original server graph and passes with the SDK's own 0.3.0 dependency. A reviewed
test-only Go overlay gives `TestErrorProneSlotSupplier` the normal positive
activity rate, preserving the slot-supplier test and production dependency
graph. The runner prints the overlay patch SHA256 and leaves release sources
unchanged. Retain the original failing run and control results as evidence.

From the infrastructure repository root:

```sh
bash tools/temporal-server/build.sh /tmp/temporal-patched-build
python3 tools/temporal-server/build-os-layer.py /tmp/temporal-patched-build --machine podman-machine-default
python3 tools/temporal-server/assemble.py /tmp/temporal-patched-build /tmp/temporal-server-patched.tar
python3 tools/temporal-server/verify-image.py /tmp/temporal-server-patched.tar --machine podman-machine-default
python3 tools/temporal-server/verify-lifecycle.py /tmp/temporal-server-patched.tar /tmp/temporal-patched-build --machine podman-machine-default
```

The build is static Linux amd64, matching the production node architecture. It
uses upstream GoReleaser's `-s -w` stripping, adds `-trimpath`, and identifies the
binary as `1.32.2+craftedsignal.5` through a source const patch. The upstream
version is a constant, so a linker `-X` flag cannot change it. `assemble.py` uses pinned Go OCI tooling and
resolves the amd64 manifest from the pinned official image index. It writes an
image archive and a JSON file containing image, archive, binary, OS layer and
provenance digests. It does not publish an image. A Dockerfile is also supplied
for builders using the same prepared binary, OS layer and provenance files as
their build context.

Use the crane assembly path for this release. The alternate Dockerfile's
whiteout adapter passes its tests, but the local Podman/Buildah storage backend
rejects the subsequent commit with a duplicate-path error. That alternate build
has not been validated; canonical assembly and execution of its image have.

The OS builder runs `apk add --upgrade` inside the exact amd64 base image with
networking disabled, a read-only mount of the locked APKs and the base's trusted
Alpine signing keys. No untrusted-package option is used. It retains apk's real
resulting filesystem and package database, then computes an OCI filesystem
delta. Archive entry timestamps are normalized to zero. BusyBox's post-upgrade
script creates the locked `klogd` service account; its password-change date is
fixed to the release date (2026-12-05) for reproducibility, retaining the locked
password. APK writes its installation log to the captured build output; the
base's existing log is retained unchanged. With `--machine`, the builder starts
the named existing Podman VM only when needed and restores its stopped state
afterward. On a host with an already available Podman service, omit that option.

The new layer replaces `/usr/local/bin/temporal-server` with UID/GID 1000 and
mode 0755, and adds `/etc/temporal/patched-sources.json`. The base image's user,
startup command, configuration templates and working directory are retained.
`/etc/temporal/os-security.json` records the APK hashes, changed filesystem paths
and OS layer digest. Repeating preparation, binary build, OS build and assembly
in a second empty directory must reproduce all recorded digests before release.

`verify-lifecycle.py` starts the archived amd64 executable in a container with
networking disabled and SQLite memory stores. It checks startup followed by
SIGTERM exits successfully with both normal progress messages on stdout and
empty stderr. Malformed templated configuration and an invalid CLI argument
must still exit 1 with their diagnostics on stderr. The report and separate
stdout/stderr logs are saved beside the archive; this regression fails on .2.

## Release and rollback gates

1. Review the patches and successful regression, persistence, SDK and server test
   results for the prepared tree. Preserve `sources.json` and the archive digest
   record with the release evidence. Run `verify-image.py` before publication:
   it executes the real amd64 binary, requires the exact custom version, checks
   the packaged hashes and inherited runtime settings, and writes a matching
   `.runtime.json` record. Keep that successful record with the archive.
2. Publish the exact archive to the private shared Artifact Registry repository
   `craftedsignal/temporal-server`. Verify that its remote digest equals the
   locally recorded image digest, scan it, and obtain the production Binary
   Authorization attestation through the established first-party release path.
   A custom server image must continue to require attestation.
3. Pin the custom repository and digest in the chart values. The image
   post-renderer recognizes this exact repository and strips the human-readable
   version tag before admission. Keep the prior official digest available for
   rollback; do not broaden vendor exemptions to the custom image.
4. Render and inspect the complete chart. Keep schema management disabled,
   replicas at two, and RollingUpdate `maxUnavailable: 0`, `maxSurge: 1`.
   Roll one deployment at a time and wait for readiness before proceeding.
5. Check the running binary version, health, pending tasks, workflow completion
   and new database errors. Exercise child workflow creation and let at least
   one scheduled scanner execution finish before claiming both warning paths
   have been observed in production. Preserve other warnings and errors.

Rollback uses the previous exact official image digest with the same chart,
configuration and database schema. The patchset does not change stored data
formats or require reverting any database migration.
