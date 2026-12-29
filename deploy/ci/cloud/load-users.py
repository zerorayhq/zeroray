#!/usr/bin/env python3
"""Creates the load test's users in the test realm (issue #264, NFR-PERF-01).

Each user gets a random password, the realm group "engineering" (the group
the end-to-end harness allows, ZERORAY_E2E_ALLOWED_GROUP) and the required
action CONFIGURE_TOTP, like bob of the realm fixture: the harness enrolls
TOTP at the first login. The users file (mode 0600) gets one
"username:password" line per user for ZERORAY_LOAD_USERS_FILE of
test/e2e/cmd/loadtest. Nothing secret is printed.

    load-users.py --base-url http://keycloak.zeroray.localhost:8080 \\
        --connect 127.0.0.1:18080 --realm zeroray-dev --count 100 \\
        --out /tmp/load-users.txt < admin-password

--named adds users that only exist (no group, no login), so that the realm
holds the named users of the sizing (2,000) while only --count of them log
in. Running it again gives the users new passwords (partial import with
OVERWRITE) and the CONFIGURE_TOTP action again, so the harness's TOTP file
of an earlier run no longer matches: use a fresh ZERORAY_E2E_TOTP_FILE.
Test realms only.
"""
import argparse
import http.client
import json
import os
import secrets
import string
import sys
import urllib.parse


def request(conn_addr, base, method, path, body=None, token=None, form=False):
    u = urllib.parse.urlsplit(base)
    host, _, port = (conn_addr or u.netloc).partition(":")
    conn = http.client.HTTPConnection(host, int(port or 80), timeout=60)
    headers = {"Host": u.netloc}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if body is not None:
        if form:
            data = urllib.parse.urlencode(body)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            data = json.dumps(body)
            headers["Content-Type"] = "application/json"
    conn.request(method, u.path.rstrip("/") + path, body=data, headers=headers)
    res = conn.getresponse()
    out = res.read()
    if res.status >= 300:
        raise SystemExit(f"{method} {path}: HTTP {res.status}")
    return json.loads(out) if out else None


def password():
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(24))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--connect", default="")
    ap.add_argument("--realm", required=True)
    ap.add_argument("--count", type=int, default=100)
    ap.add_argument("--named", type=int, default=0, help="further users that only exist")
    ap.add_argument("--prefix", default="load-")
    ap.add_argument("--group", default="engineering")
    ap.add_argument("--admin-user", default="admin")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    if a.count < 1 or a.named < 0:
        raise SystemExit("--count must be at least 1 and --named at least 0")
    admin_password = sys.stdin.readline().rstrip("\n")

    def token():
        # A new token per batch: the master realm's tokens live one minute.
        return request(a.connect, a.base_url, "POST", "/realms/master/protocol/openid-connect/token",
                       {"grant_type": "password", "client_id": "admin-cli",
                        "username": a.admin_user, "password": admin_password}, form=True)["access_token"]
    users, lines = [], []
    for i in range(a.count + a.named):
        name = f"{a.prefix}{i:04d}"
        u = {"username": name, "email": f"{name}@load.zeroray.invalid", "emailVerified": True,
             "firstName": "Load", "lastName": f"User {i:04d}", "enabled": True}
        if i < a.count:
            pw = password()
            u.update({"requiredActions": ["CONFIGURE_TOTP"], "groups": ["/" + a.group],
                      "credentials": [{"type": "password", "value": pw, "temporary": False}]})
            lines.append(f"{name}:{pw}")
        users.append(u)
    for start in range(0, len(users), 500):
        request(a.connect, a.base_url, "POST", f"/admin/realms/{urllib.parse.quote(a.realm)}/partialImport",
                {"ifResourceExists": "OVERWRITE", "users": users[start:start + 500]}, token=token())
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"{len(users)} users in realm {a.realm}, {a.count} of them in group {a.group} in {a.out}")


if __name__ == "__main__":
    main()
