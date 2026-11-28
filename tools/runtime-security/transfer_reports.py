#!/usr/bin/env python3
"""Bounded transfer of sanitized runtime reports through private job outputs."""
import argparse
import base64
import gzip
import json
import os
from pathlib import Path
import re
import stat
import zlib

MAX_ENCODED = 65536  # Below both the job-output and per-environment-value limits.
MAX_RAW = 4 * 1024 * 1024
NAME = re.compile(r"(?:summary|inventory|scan-[0-9]{1,3})\.json\Z")


def validate(packet):
    if not isinstance(packet, dict) or set(packet) != {"schema", "files"} or type(packet["schema"]) is not int or packet["schema"] != 1:
        raise ValueError("invalid report envelope")
    files = packet["files"]
    if not isinstance(files, dict) or not 2 <= len(files) <= 130 or not {"summary.json", "inventory.json"} <= files.keys():
        raise ValueError("missing or excessive reports")
    if any(not NAME.fullmatch(name) or not isinstance(value, dict) for name, value in files.items()):
        raise ValueError("invalid report filename or content")
    return files


def pack(directory):
    files = {}
    size = 0
    for path in directory.glob("*.json"):
        info = path.lstat()
        size += info.st_size
        if not NAME.fullmatch(path.name) or not stat.S_ISREG(info.st_mode) or size > MAX_RAW or len(files) >= 130:
            raise ValueError("invalid report source")
        files[path.name] = json.loads(path.read_bytes())
    packet = {"schema": 1, "files": files}
    validate(packet)
    raw = json.dumps(packet, separators=(",", ":"), sort_keys=True).encode()
    if len(raw) > MAX_RAW:
        raise ValueError("reports exceed transfer limit")
    encoded = base64.b64encode(gzip.compress(raw, mtime=0)).decode()
    if len(encoded) > MAX_ENCODED:
        raise ValueError("reports exceed job output limit")
    return encoded


def unpack(encoded, directory):
    if not encoded or len(encoded) > MAX_ENCODED:
        raise ValueError("missing or oversized report transfer")
    try:
        raw = base64.b64decode(encoded, validate=True)
        decoder = zlib.decompressobj(wbits=31)
        unpacked = decoder.decompress(raw, MAX_RAW + 1)
        if len(unpacked) > MAX_RAW or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ValueError("invalid or oversized compressed reports")
        files = validate(json.loads(unpacked))
    except (ValueError, zlib.error, UnicodeError) as error:
        raise ValueError("invalid report transfer") from error
    # Refuse pre-existing directories/symlinks; report validation later independently
    # checks the full inventory/scope/count consistency before any issue closure.
    directory.mkdir(mode=0o700)
    for name, value in files.items():
        path = directory / name
        with open(path, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
            json.dump(value, stream, separators=(",", ":"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("pack", "unpack"))
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    if args.mode == "pack":
        bundle = pack(args.directory)
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            stream.write("bundle=" + bundle + "\n")
    else:
        unpack(os.environ.get("REPORT_BUNDLE", ""), args.directory)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError):
        raise SystemExit("Sanitized report transfer failed; no clean result can be inferred.")
