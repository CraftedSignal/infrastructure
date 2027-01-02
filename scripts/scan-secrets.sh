#!/usr/bin/env bash
# CraftedSignal TruffleHog secret-scan guard v1
set -euo pipefail
# Scan the original object graph that Git will transfer, not replacement views.
export GIT_NO_REPLACE_OBJECTS=1
unset GIT_GRAFT_FILE

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo 'Usage: scripts/scan-secrets.sh HEAD_COMMIT [BASE_COMMIT]' >&2
  exit 2
fi
if ! command -v trufflehog >/dev/null 2>&1; then
  echo 'Secret scan unavailable: install TruffleHog before pushing.' >&2
  exit 1
fi
if ! root="$(git rev-parse --show-toplevel 2>/dev/null)" ||
   ! object_head="$(git rev-parse --verify --end-of-options "$1^{object}" 2>/dev/null)" ||
   ! head="$(git rev-parse --verify --end-of-options "$1^{commit}" 2>/dev/null)"; then
  echo 'Secret scan could not resolve the outgoing commit; push blocked.' >&2
  exit 1
fi
if [ "$(git rev-parse --is-shallow-repository)" != false ]; then
  echo 'Secret scan requires full history. Fetch with --unshallow before pushing.' >&2
  exit 1
fi
if [ -s "$(git rev-parse --git-path info/grafts)" ]; then
  echo 'Custom graft history prevents a complete secret scan; push blocked.' >&2
  exit 1
fi

revisions=("$object_head")
object_args=(--objects --no-object-names "$object_head")
if [ "$#" -eq 2 ] &&
   base="$(git rev-parse --verify --end-of-options "$2^{commit}" 2>/dev/null)" &&
   git merge-base --is-ancestor "$base" "$head"; then
  object_args+=("^$base")
  revisions+=("^$base")
fi
# New branches, unavailable remote commits, and rewritten history get a full scan.
umask 077
scan_dir="$(mktemp -d "${TMPDIR:-/tmp}/craftedsignal-secret-scan.XXXXXX")"
trap 'rm -rf -- "$scan_dir"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Do not let callers select TruffleHog's special pre-commit mode.
unset TRUFFLEHOG_PRE_COMMIT PRE_COMMIT HUSKY HUSKY_GIT_PARAMS

fail_objects() {
  echo 'Outgoing Git objects could not be fully scanned or contain an opaque archive; push blocked.' >&2
  exit 1
}
if ! command -v python3 >/dev/null 2>&1; then
  echo 'Python 3 is required for the publication guard; push blocked.' >&2
  exit 1
fi
# A harmless-looking plan or audit export is still a confidential artifact.
# Include merge diffs and deleted paths, rather than checking only HEAD.
git -C "$root" log --format= --name-only -z --root -m --full-history --diff-filter=ACMRTUXB "${revisions[@]}" -- \
  > "$scan_dir/paths" 2> "$scan_dir/scanner.log" || fail_objects
if ! python3 -I - "$scan_dir/paths" <<'POLICY'
import pathlib, re, sys
private = re.compile(
    r'(^|/)([^/]*\.tfstate(\.[^/]*)?|[^/]*\.tfplan(\.[^/]*)?|tfplan(\.[^/]*)?|'
    r'plan\.(out|json)|terraform-plan[^/]*\.json|plan_output\.txt|drift_output\.txt|[^/]*\.tfvars(\.json)?|'
    r'application_default_credentials\.json|[^/]*service-account-key[^/]*\.json|'
    r'id_(rsa|dsa|ecdsa|ed25519)|[^/]*\.(pem|key|p12|pfx|jks|keystore))$', re.I)
for raw in pathlib.Path(sys.argv[1]).read_bytes().split(b'\0'):
    name = raw.decode('utf-8', 'surrogateescape').strip('\n')
    leaf = name.rsplit('/', 1)[-1]
    if (private.search(name) or
        re.search(r'(^|/)(terraform/environments/[^/]+/output/|private-artifacts/|docs/(security|operations|runbooks|superpowers)/)', name) or
        name in ('RELEASE_HANDOFF.md', 'docs/secret-rotation-inventory.md') or
        leaf == '.env' or (leaf.startswith('.env.') and leaf != '.env.example')):
        raise SystemExit(1)
POLICY
then
  echo 'Confidential artifact path found in outgoing history; push blocked.' >&2
  exit 1
fi
mkdir "$scan_dir/objects"
# Scan complete object contents, not patches: patches can omit merge resolutions.
# Hash filenames also avoid checking out symlinks or running content filters.
git -C "$root" rev-list "${object_args[@]}" > "$scan_dir/ids" 2> "$scan_dir/scanner.log" || fail_objects
# One batch reader avoids a Git process for every historical object. Isolated
# Python ignores repository modules and environment-provided import paths.
if ! python3 -I - "$root" "$scan_dir/ids" "$scan_dir/objects" <<'OBJECTS'
import pathlib, re, subprocess, sys, tarfile
repository, ids, destination = sys.argv[1:]
# GitHub signs every merge. A signature is random text that can look like a key,
# and its commit stays in the history. Only a whole armored block is left out.
signature = re.compile(rb'\ngpgsig -----BEGIN (PGP|SSH) SIGNATURE-----(?:\n [A-Za-z0-9+/=]*)*\n -----END \1 SIGNATURE-----(?=\n|$)')
process = subprocess.Popen(['git', '-c', 'core.fsmonitor=false', '-C', repository, 'cat-file', '--batch'],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
try:
    for oid in pathlib.Path(ids).read_text().splitlines():
        if not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', oid):
            raise ValueError()
        process.stdin.write((oid + '\n').encode()); process.stdin.flush()
        header = process.stdout.readline().split()
        if len(header) != 3 or header[1] not in (b'blob', b'commit', b'tag', b'tree'):
            raise ValueError()
        size = int(header[2])
        if size > 64 * 1024 * 1024:
            raise ValueError()
        data = process.stdout.read(size)
        if len(data) != size or process.stdout.read(1) != b'\n':
            raise ValueError()
        if header[1] == b'blob':
            # Generated archives belong outside source. Reject them even when
            # disguised as images: upstream archive readers can skip members.
            archive = data.startswith((b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08',
                b'\x1f\x8b', b'BZh', b'\xfd7zXZ\x00', b'7z\xbc\xaf\x27\x1c', b'Rar!', b'\x28\xb5\x2f\xfd'))
            if len(data) >= 512 and any(data[:512]):
                try:
                    tarfile.TarInfo.frombuf(data[:512], 'utf-8', 'surrogateescape')
                    archive = True
                except (tarfile.TarError, ValueError):
                    pass
            if archive:
                raise ValueError()
        if header[1] == b'commit':
            headers, blank, message = data.partition(b'\n\n')
            data = signature.sub(b'', headers) + blank + message
        if header[1] == b'tree':
            pos = 0; names = []
            width = len(oid) // 2
            while pos < len(data):
                end = data.index(b'\0', pos); names.append(data[pos:end]); pos = end + 1 + width
            data = b'\n'.join(names)
        (pathlib.Path(destination) / oid).write_bytes(data)
    process.stdin.close()
    if process.wait() != 0:
        raise ValueError()
except Exception:
    process.kill(); process.wait()
    raise SystemExit(1) from None
OBJECTS
then
  fail_objects
fi

scan_batch() {
  if (
    cd "$scan_dir"
    trufflehog filesystem "$@" \
      --no-verification --no-update --no-ignore-tag \
      --results=verified,unknown,unverified,filtered_unverified \
      --archive-max-size=64MB --archive-max-depth=3 --archive-timeout=15s \
      --fail --fail-on-scan-errors --json </dev/null
  ) >> "$scan_dir/scanner.log" 2>&1; then
    return 0
  else
    status=$?
    if [ "$status" -eq 183 ]; then
      echo 'Potential secret found in outgoing commit history; push blocked. Inspect locally before pushing.' >&2
    else
      echo 'TruffleHog could not complete the secret scan; push blocked.' >&2
    fi
    # Raw output can contain credentials, including in its "Redacted" field.
    exit "$status"
  fi
}
# Explicit file roots report scan errors correctly; directory traversal can
# otherwise only log a per-file failure. Bound batches to avoid argv limits.
batch=()
count=0
for object in "$scan_dir/objects/"*; do
  [ -f "$object" ] || continue
  batch+=("$object")
  count=$((count + 1))
  if [ "$count" -eq 128 ]; then
    scan_batch "${batch[@]}"
    batch=()
    count=0
  fi
done
if [ "$count" -gt 0 ]; then
  scan_batch "${batch[@]}"
fi
if ! python3 -I - "$scan_dir/scanner.log" <<'SCAN_STATUS'
import json, pathlib, re, sys
try:
    for line in pathlib.Path(sys.argv[1]).read_bytes().splitlines():
        if not line.strip():
            continue
        value = json.loads(line)
        if (not isinstance(value, dict) or 'DetectorName' in value or
            not re.fullmatch(r'info(?:-\d+)?|debug|trace', value.get('level', '')) or
            value.get('error') or value.get('scan_errors', 0)):
            raise ValueError()
except Exception:
    raise SystemExit(1) from None
SCAN_STATUS
then
  echo 'Secret scan was incomplete or returned unsafe records; push blocked.' >&2
  exit 1
fi
echo 'TruffleHog secret scan passed.'
