#!/usr/bin/env python3
"""Probe deployed reporting admission without sending query content or bot tokens."""
import argparse
import http.cookies
import json
import urllib.error
import urllib.parse
import urllib.request

ORIGIN = 'https://convert.craftedsignal.io'

def probe(url, method='GET', origin=ORIGIN, headers=None):
    fields = {'Origin': origin, **(headers or {})}
    if method == 'OPTIONS':
        fields.update({'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type,x-bot-token,x-csrf-token'})
    request = urllib.request.Request(url, method=method, headers=fields)
    try:
        response = urllib.request.urlopen(request, timeout=15)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, response.headers, response.read(4096)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', required=True)
    parser.add_argument('--run-url', required=True)
    args = parser.parse_args()
    endpoint = urllib.parse.urlsplit(args.endpoint)
    direct = urllib.parse.urlsplit(args.run_url)
    if endpoint.scheme != 'https' or endpoint.path != '/v1/reports' or endpoint.query or endpoint.fragment or direct.scheme != 'https' or not direct.hostname or not direct.hostname.endswith('.run.app') or direct.query or direct.fragment:
        parser.error('Use an exact HTTPS report endpoint and direct run.app URL without query/fragment')
    origin_url = urllib.parse.urlunsplit((endpoint.scheme, endpoint.netloc, '', '', ''))
    checks = [
        ('allowed credentialed preflight', args.endpoint, 'OPTIONS', ORIGIN, {204}),
        ('foreign origin refused', args.endpoint, 'OPTIONS', 'https://foreign.invalid', {403}),
        ('unknown route refused', origin_url + '/unknown-probe', 'GET', ORIGIN, {404}),
        ('GET reports refused', args.endpoint, 'GET', ORIGIN, {405}),
        ('missing CSRF refused', args.endpoint, 'POST', ORIGIN, {403}),
        ('direct host refused', args.run_url.rstrip('/') + '/v1/reports', 'OPTIONS', ORIGIN, {403}),
    ]
    failed = False
    for label, url, method, request_origin, expected in checks:
        status, headers, _ = probe(url, method, request_origin)
        success = status in expected
        if label == 'allowed credentialed preflight':
            success = success and headers.get('Access-Control-Allow-Origin') == ORIGIN and headers.get('Access-Control-Allow-Credentials') == 'true'
        print(f"{'PASS' if success else 'FAIL'} {label}: HTTP {status}")
        failed |= not success
    status, headers, body = probe(origin_url + '/v1/csrf')
    cookie = http.cookies.SimpleCookie()
    cookie.load(headers.get('Set-Cookie', ''))
    token = json.loads(body).get('csrfToken') if status == 200 else None
    nonce = cookie.get('__Host-csrf')
    success = bool(nonce and token == nonce.value and nonce['secure'] and nonce['httponly'] and nonce['samesite'].lower() == 'strict' and nonce['path'] == '/' and not nonce['domain'] and nonce['max-age'] == '600' and headers.get('Cache-Control') == 'no-store')
    print(f"{'PASS' if success else 'FAIL'} host-only Secure/HttpOnly/Strict cookie: HTTP {status}")
    failed |= not success
    raise SystemExit(1 if failed else 0)

if __name__ == '__main__':
    main()
