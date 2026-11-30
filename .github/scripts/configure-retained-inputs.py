#!/usr/bin/env python3
"""Fail closed when private retained IAM inputs are absent from CI."""
import ipaddress
import json
import os
import re
import sys

if len(sys.argv) != 2 or sys.argv[1] not in {"shared", "prod"}:
    sys.exit("::error::Retained input configuration requires a shared or prod scope")

# Production requires its own canonical control-plane networks rather than
# falling back to an empty default.
if sys.argv[1] == "prod":
    try:
        networks = json.loads(os.environ.get("PROD_MASTER_AUTHORIZED_NETWORKS", ""))
        if not isinstance(networks, list):
            raise ValueError("expected network list")
        for network in networks:
            if not isinstance(network, dict) or set(network) != {"cidr", "name"}:
                raise ValueError("expected network object")
            if not isinstance(network["name"], str) or not network["name"].strip():
                raise ValueError("expected network name")
            cidr = network["cidr"]
            if not isinstance(cidr, str) or "/" not in cidr:
                raise ValueError("expected CIDR string")
            address_range = ipaddress.ip_network(cidr, strict=True)
            if address_range.version != 4 or address_range.prefixlen < 24:
                raise ValueError("expected IPv4 /24 or narrower")
    except (ValueError, TypeError):
        sys.exit("::error::PROD_MASTER_AUTHORIZED_NETWORKS must contain a reviewed JSON list of objects with a name and IPv4 CIDR (/24 or narrower); refusing production network defaults")
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as environment:
        environment.write("TF_VAR_authorized_networks=" + json.dumps(networks, separators=(",", ":")) + "\n")
    sys.exit(0)

exports = []
if sys.argv[1] == "shared":
    try:
        readers = json.loads(os.environ.get("ARTIFACT_REGISTRY_READER_SERVICE_ACCOUNTS", ""))
        if not isinstance(readers, list) or not readers:
            raise ValueError("expected nonempty list")
        for reader in readers:
            if not isinstance(reader, str) or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9._-]*@(?:[a-z][a-z0-9-]*\.iam|developer)\.gserviceaccount\.com", reader
            ):
                raise ValueError("expected service account email")
    except (ValueError, TypeError):
        sys.exit("::error::ARTIFACT_REGISTRY_READER_SERVICE_ACCOUNTS must contain a nonempty JSON list of retained reader service-account emails; refusing to remove image-pull access")
    exports.append("TF_VAR_artifact_registry_reader_service_accounts=" + json.dumps(readers, separators=(",", ":")))

# Validate every input before exporting any, and never print the private values.
with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as environment:
    environment.write("\n".join(exports) + "\n")
