#!/usr/bin/env python3
"""Read-only smoke probes for an operator's deployed reporting service.

No real query, bot token or credentials are sent. The direct URL must be a
run.app hostname obtained from Cloud Run, not the public reporting edge.
"""
import argparse
import urllib.error
import urllib.parse
import urllib.request


def probe(url, method, origin):
    headers = {"Origin": origin}
    if method == "OPTIONS":
        headers.update({"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type,x-bot-token"})
    request = urllib.request.Request(url, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.headers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True, help="Full reporting HTTPS URL, ending /v1/reports")
    parser.add_argument("--run-url", required=True, help="Default Cloud Run run.app URL to test for bypass denial")
    args = parser.parse_args()
    edge = urllib.parse.urlsplit(args.endpoint)
    direct = urllib.parse.urlsplit(args.run_url)
    if edge.scheme != "https" or edge.path != "/v1/reports" or edge.query or edge.fragment or direct.scheme != "https" or not direct.hostname or not direct.hostname.endswith(".run.app") or direct.query or direct.fragment:
        parser.error("Use the exact HTTPS endpoint and a direct run.app URL without query/fragment")
    origin = "https://craftedsignal.github.io"
    checks = [
        ("allowed preflight", args.endpoint, "OPTIONS", origin, {204}),
        ("foreign origin blocked", args.endpoint, "OPTIONS", "https://foreign.invalid", {403}),
        ("unknown route blocked", urllib.parse.urlunsplit((edge.scheme, edge.netloc, "/unknown-probe", "", "")), "GET", origin, {403}),
        ("GET blocked", args.endpoint, "GET", origin, {403}),
        ("direct run.app denied", args.run_url.rstrip("/") + "/v1/reports", "OPTIONS", origin, {403, 404}),
    ]
    failed = False
    for label, url, method, request_origin, expected in checks:
        status, headers = probe(url, method, request_origin)
        success = status in expected
        if label == "allowed preflight":
            success = success and headers.get("Access-Control-Allow-Origin") == origin
        print(f"{'PASS' if success else 'FAIL'} {label}: HTTP {status}")
        failed = failed or not success
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
