#!/usr/bin/env python3
"""Require reviewed operator access inputs without logging their contents."""
import ipaddress
import json
import os
import sys

try:
    cidrs = json.loads(os.environ.get("OPERATOR_ACCESS_CIDRS", ""))
    if not isinstance(cidrs, list) or not cidrs:
        raise ValueError("expected a nonempty list")
    for cidr in cidrs:
        if not isinstance(cidr, str):
            raise ValueError("expected a CIDR string")
        network = ipaddress.ip_network(cidr, strict=True)
        if network.version != 4 or network.prefixlen < 24:
            raise ValueError("expected an IPv4 CIDR of /24 or narrower")
except (ValueError, TypeError):
    sys.exit("::error::OPERATOR_ACCESS_CIDRS must contain a nonempty JSON list of reviewed IPv4 CIDRs (/24 or narrower); refusing shared Terraform defaults")

with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as environment:
    environment.write("TF_VAR_operator_access_cidrs=" + json.dumps(cidrs, separators=(",", ":")) + "\n")
