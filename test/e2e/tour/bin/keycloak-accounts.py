#!/usr/bin/env python3
"""Creates the feature tour's test accounts in a Keycloak realm (ADR-0061).

One account per tour role, each with a random password and a TOTP
credential set up in advance, so that every sign-in runs password and
one-time code and no sign-in has to enrol a second factor. The accounts are
written to a secrets file for the tour (schema/secrets.schema.json, mode
0600). Nothing secret is printed: stdout lists the realm groups that need an
admin role mapping in ZeroRay, one "<group>\\t<role>" line each.

    keycloak-accounts.py --base-url http://keycloak.example.test:8080 \\
        --realm zeroray-dev --out /run/tour/secrets.json < admin-password

The Keycloak administrator's password comes on stdin (user "admin" of the
master realm unless --admin-user says otherwise). --connect host:port sends
the requests to another address (a port-forward) with the base URL's Host
header. Running it again gives every account a new password and a new TOTP
secret (partial import with OVERWRITE); the groups are kept.

--keycloak-admin also creates "<prefix>keycloak-admin", a user of the same
realm that holds only the realm-management roles for users and groups
(KEYCLOAK_ADMIN_ROLES) and no second factor, and writes it as keycloak_admin
of the secrets file (capability keycloak-admin: features that change group
membership or create accounts, framework/keycloak.ts). It gets its token by a
password grant on the realm's admin-cli client, so this needs a realm that
allows password grants (the k3d realm keeps the realm file's flows).

--security-key <role> (repeatable) gives that role's account the realm role
zeroray-security-key instead of a TOTP credential: its first sign-in
registers a security key (the realm's setup subflow for that role, amr hwk),
which the tour's virtual authenticator does and keeps in its state directory
(capability webauthn-user, login.portal-security-key). The secrets file then
has no totp_seed for it. The realm must have the role and that subflow (the
k3d realm fixture test/fixtures/keycloak/realm-zeroray-dev.json.tmpl).
Firefox and WebKit have no virtual authenticator, so such a role also gets a
TOTP twin, "<prefix><suffix>-totp" in the same groups, written as
"<role>@firefox" and "<role>@webkit" (framework/secrets.ts accountFor): the
tour plays the role with it in those browsers (FR-ACC-01, issue #268).

The k3d install (deploy/ci/k3d-install.sh) runs it for the tour job of the
end-to-end workflow (NFR-QA-02, issue #157). Test realms only: never point it
at a production identity provider.
"""
import argparse
import base64
import http.client
import json
import os
import secrets
import string
import sys
import urllib.parse

# role: (username suffix, realm groups, ZeroRay admin role or None).
# user-allowed is in the realm's "engineering" group and user-denied in
# "contractors", as bob and carol of the Go harness; the admin roles get a
# group each, mapped to exactly one role, so the RBAC matrix can be checked.
ACCOUNTS = {
    "system-admin": ("sysadmin", ["tour-system-admins"], "System Administrator"),
    "policy-admin": ("policy-admin", ["tour-policy-admins"], "Policy Administrator"),
    "auditor": ("auditor", ["tour-auditors"], "Auditor"),
    "access-approver": ("approver", ["tour-access-approvers"], "Access Approver"),
    "user-allowed": ("allowed", ["engineering"], None),
    "user-denied": ("denied", ["contractors"], None),
    "user-totp": ("totp", ["engineering"], None),
}


# Realm role that makes the realm's setup subflow register a security key
# instead of TOTP at the first sign-in (--security-key).
SECURITY_KEY_ROLE = "zeroray-security-key"

# Browsers without a virtual authenticator (framework/secrets.ts
# hasVirtualAuthenticator): a --security-key role is played there by its TOTP
# twin.
NO_VIRTUAL_AUTHENTICATOR = ["firefox", "webkit"]

# Realm-management roles of the --keycloak-admin user: read and change users
# and groups of this realm, nothing else (no clients, flows or realm settings).
KEYCLOAK_ADMIN_ROLES = ["manage-users", "view-users", "query-users", "query-groups"]


class Keycloak:
    def __init__(self, base_url, connect):
        u = urllib.parse.urlsplit(base_url)
        if u.scheme not in ("http", "https"):
            raise SystemExit("--base-url must be http or https")
        self.host_header = u.netloc
        self.prefix = u.path.rstrip("/")
        target = connect or u.netloc
        host, _, port = target.rpartition(":") if ":" in target else (target, "", "")
        port = int(port) if port else (443 if u.scheme == "https" else 80)
        cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        self.connect = lambda: cls(host, port, timeout=30)
        self.token = None

    def call(self, method, path, body=None, form=None, ok=(200, 201, 204)):
        headers = {"Host": self.host_header}
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            data = json.dumps(body)
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        conn = self.connect()
        try:
            conn.request(method, self.prefix + path, body=data, headers=headers)
            res = conn.getresponse()
            raw = res.read()
        finally:
            conn.close()
        if res.status not in ok:
            # Keycloak's error bodies hold no request values; cut them short anyway.
            raise SystemExit(f"Keycloak {method} {path}: HTTP {res.status} {raw[:200].decode(errors='replace')}")
        return json.loads(raw) if raw else None

    def login(self, user, password):
        tok = self.call("POST", "/realms/master/protocol/openid-connect/token",
                        form={"grant_type": "password", "client_id": "admin-cli", "username": user, "password": password})
        self.token = tok["access_token"]


def totp_secret():
    # Keycloak keeps the raw secret; its UTF-8 bytes are the HMAC key, and the
    # base32 of those bytes is what an authenticator app (and the tour) gets.
    raw = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20))
    return raw, base64.b32encode(raw.encode()).decode()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--connect", default="")
    ap.add_argument("--realm", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--admin-user", default="admin")
    ap.add_argument("--username-prefix", default="tour-")
    ap.add_argument("--email-domain", default="tour.zeroray.invalid")
    ap.add_argument("--keycloak-admin", action="store_true",
                    help="also create a realm user for user and group administration (keycloak_admin)")
    ap.add_argument("--security-key", action="append", default=[], choices=sorted(ACCOUNTS), metavar="ROLE",
                    help="this role's account registers a security key at its first sign-in instead of getting TOTP")
    a = ap.parse_args()

    admin_password = sys.stdin.read().strip()
    if not admin_password:
        raise SystemExit("the Keycloak administrator's password is expected on stdin")
    kc = Keycloak(a.base_url, a.connect)
    kc.login(a.admin_user, admin_password)
    realm = urllib.parse.quote(a.realm, safe="")

    groups = sorted({g for _, gs, role in ACCOUNTS.values() if role for g in gs})
    kc.call("POST", f"/admin/realms/{realm}/partialImport",
            {"ifResourceExists": "SKIP", "groups": [{"name": g, "path": "/" + g} for g in groups]})

    users, out = [], {"accounts": {}}
    # (role, username suffix, groups, security key, TOTP twin of a security key role)
    plan = [(role, suffix, gs, role in a.security_key, False) for role, (suffix, gs, _) in ACCOUNTS.items()]
    plan += [(role, suffix + "-totp", gs, False, True)
             for role, (suffix, gs, _) in ACCOUNTS.items() if role in a.security_key]
    for role, suffix, gs, security_key, twin in plan:
        username = a.username_prefix + suffix
        password = secrets.token_urlsafe(24)
        user = {
            "username": username,
            "email": f"{username}@{a.email_domain}",
            "emailVerified": True,
            "firstName": "Tour",
            "lastName": role,
            "enabled": True,
            "requiredActions": [],
            "groups": ["/" + g for g in gs],
            "credentials": [{"type": "password", "value": password, "temporary": False}],
        }
        account = {"username": username, "password": password}
        if security_key:
            user["realmRoles"] = [SECURITY_KEY_ROLE]
        else:
            raw, seed = totp_secret()
            user["credentials"].append({
                "type": "otp", "userLabel": "feature tour",
                "secretData": json.dumps({"value": raw}),
                "credentialData": json.dumps({"subType": "totp", "digits": 6, "counter": 0, "period": 30, "algorithm": "HmacSHA1"})})
            account["totp_seed"] = seed
        users.append(user)
        if twin:
            for browser in NO_VIRTUAL_AUTHENTICATOR:
                out["accounts"][f"{role}@{browser}"] = account
        else:
            out["accounts"][role] = account
    if a.keycloak_admin:
        username = a.username_prefix + "keycloak-admin"
        password = secrets.token_urlsafe(24)
        users.append({
            "username": username,
            "email": f"{username}@{a.email_domain}",
            "emailVerified": True,
            "firstName": "Tour",
            "lastName": "keycloak-admin",
            "enabled": True,
            "requiredActions": [],
            "groups": [],
            "clientRoles": {"realm-management": KEYCLOAK_ADMIN_ROLES},
            "credentials": [{"type": "password", "value": password, "temporary": False}],
        })
        out["keycloak_admin"] = {"username": username, "password": password, "realm": a.realm}
    kc.call("POST", f"/admin/realms/{realm}/partialImport", {"ifResourceExists": "OVERWRITE", "users": users})

    fd = os.open(a.out + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    os.replace(a.out + ".tmp", a.out)
    os.chmod(a.out, 0o600)

    for _, gs, role in ACCOUNTS.values():
        if role:
            for g in gs:
                print(f"{g}\t{role}")


if __name__ == "__main__":
    main()
