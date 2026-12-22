"""Unit tests of keycloak-accounts.py (NFR-QA-02, issue #158, follow-up of #179).

A fake Keycloak admin API records what the script sends; the tests check the
accounts, groups and TOTP credentials it creates, the secrets file (mode
0600) and that nothing secret reaches stdout or stderr. Run with
`npm run unit` in test/e2e/tour or
`python3 -m unittest discover -s test/e2e/tour/bin -p 'test_*.py'`.
"""
import base64
import http.server
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keycloak-accounts.py")
ADMIN_PASSWORD = "admin-password-for-the-fake"
ROLES = {"system-admin", "policy-admin", "auditor", "access-approver", "user-allowed", "user-denied", "user-totp"}


class FakeKeycloak(http.server.BaseHTTPRequestHandler):
    calls = []
    fail_import = False

    def log_message(self, *args):
        pass

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode()

    def _reply(self, status, obj=None):
        raw = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        body = self._body()
        FakeKeycloak.calls.append({"path": self.path, "host": self.headers.get("Host"),
                                   "auth": self.headers.get("Authorization"), "body": body})
        if self.path == "/realms/master/protocol/openid-connect/token":
            form = urllib.parse.parse_qs(body)
            if form.get("password") != [ADMIN_PASSWORD] or form.get("grant_type") != ["password"]:
                return self._reply(401, {"error": "invalid_grant"})
            return self._reply(200, {"access_token": "fake-admin-token"})
        if self.path.endswith("/partialImport"):
            if self.headers.get("Authorization") != "Bearer fake-admin-token":
                return self._reply(401, {"error": "unauthorized"})
            if FakeKeycloak.fail_import:
                return self._reply(500, {"error": "boom"})
            return self._reply(200, {"added": 1})
        return self._reply(404, {"error": "not found"})


class KeycloakAccountsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeKeycloak)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        FakeKeycloak.calls = []
        FakeKeycloak.fail_import = False
        self.dir = tempfile.mkdtemp(prefix="uxt-kc-")
        self.out = os.path.join(self.dir, "tour-secrets.json")

    def load(self):
        with open(self.out) as f:
            return json.load(f)

    def run_script(self, password=ADMIN_PASSWORD, *extra):
        return subprocess.run(
            [sys.executable, "-I", SCRIPT, "--base-url", "http://keycloak.example.test:8080",
             "--connect", f"127.0.0.1:{self.port}", "--realm", "zeroray dev", "--out", self.out, *extra],
            input=password, capture_output=True, text=True, timeout=60)

    def test_nfr_qa_02_creates_one_account_per_role_with_password_and_totp(self):
        res = self.run_script()
        self.assertEqual(res.returncode, 0, res.stderr)
        secrets = self.load()
        self.assertEqual(set(secrets["accounts"]), ROLES)
        self.assertEqual(stat.S_IMODE(os.stat(self.out).st_mode), 0o600)
        imports = [c for c in FakeKeycloak.calls if c["path"].endswith("/partialImport")]
        self.assertEqual(len(imports), 2)
        # The realm name is quoted into the path; the Host header is the base URL's.
        self.assertTrue(all(c["path"] == "/admin/realms/zeroray%20dev/partialImport" for c in imports))
        self.assertTrue(all(c["host"] == "keycloak.example.test:8080" for c in FakeKeycloak.calls))
        groups = json.loads(imports[0]["body"])
        self.assertEqual(groups["ifResourceExists"], "SKIP")
        self.assertEqual({g["name"] for g in groups["groups"]},
                         {"tour-system-admins", "tour-policy-admins", "tour-auditors", "tour-access-approvers"})
        users = json.loads(imports[1]["body"])
        self.assertEqual(users["ifResourceExists"], "OVERWRITE")
        by_name = {u["username"]: u for u in users["users"]}
        for role, acc in secrets["accounts"].items():
            u = by_name[acc["username"]]
            self.assertTrue(acc["username"].startswith("tour-"), role)
            self.assertGreaterEqual(len(acc["password"]), 24)
            creds = {c["type"]: c for c in u["credentials"]}
            self.assertEqual(creds["password"]["value"], acc["password"])
            self.assertFalse(creds["password"]["temporary"])
            # The seed in the secrets file is the base32 of the raw secret Keycloak stores.
            raw = json.loads(creds["otp"]["secretData"])["value"]
            self.assertEqual(base64.b32decode(acc["totp_seed"]).decode(), raw)
            self.assertEqual(json.loads(creds["otp"]["credentialData"])["period"], 30)
            self.assertEqual(u["requiredActions"], [])
        self.assertEqual(by_name["tour-allowed"]["groups"], ["/engineering"])
        self.assertEqual(by_name["tour-totp"]["groups"], ["/engineering"])
        self.assertEqual(by_name["tour-denied"]["groups"], ["/contractors"])

    def test_nfr_qa_02_keycloak_admin_is_a_realm_user_with_user_and_group_roles_only(self):
        res = self.run_script(ADMIN_PASSWORD, "--keycloak-admin")
        self.assertEqual(res.returncode, 0, res.stderr)
        secrets = self.load()
        self.assertEqual(set(secrets["accounts"]), ROLES)
        kc = secrets["keycloak_admin"]
        self.assertEqual(kc["username"], "tour-keycloak-admin")
        self.assertEqual(kc["realm"], "zeroray dev")
        self.assertGreaterEqual(len(kc["password"]), 24)
        users = json.loads([c for c in FakeKeycloak.calls if c["path"].endswith("/partialImport")][1]["body"])["users"]
        u = next(x for x in users if x["username"] == "tour-keycloak-admin")
        self.assertEqual(u["clientRoles"], {"realm-management": ["manage-users", "view-users", "query-users", "query-groups"]})
        self.assertEqual(u["groups"], [])
        self.assertEqual([c["type"] for c in u["credentials"]], ["password"])
        self.assertEqual(u["credentials"][0]["value"], kc["password"])
        self.assertNotIn(kc["password"], res.stdout + res.stderr)
        # Without the option there is none.
        self.assertEqual(self.run_script().returncode, 0)
        self.assertNotIn("keycloak_admin", self.load())

    def test_fr_idn_04_fr_acc_01_nfr_qa_02_security_key_account_gets_the_role_and_a_totp_twin(self):
        res = self.run_script(ADMIN_PASSWORD, "--security-key", "user-allowed")
        self.assertEqual(res.returncode, 0, res.stderr)
        secrets = self.load()
        self.assertEqual(set(secrets["accounts"]), ROLES | {"user-allowed@firefox", "user-allowed@webkit"})
        self.assertNotIn("totp_seed", secrets["accounts"]["user-allowed"])
        self.assertIn("totp_seed", secrets["accounts"]["user-totp"])
        users = {u["username"]: u for u in json.loads([c for c in FakeKeycloak.calls if c["path"].endswith("/partialImport")][1]["body"])["users"]}
        allowed = users["tour-allowed"]
        self.assertEqual(allowed["realmRoles"], ["zeroray-security-key"])
        self.assertEqual([c["type"] for c in allowed["credentials"]], ["password"])
        self.assertEqual(allowed["groups"], ["/engineering"])
        self.assertNotIn("realmRoles", users["tour-totp"])
        self.assertEqual(sorted(c["type"] for c in users["tour-totp"]["credentials"]), ["otp", "password"])
        # FR-ACC-01: Firefox and WebKit have no virtual authenticator; they
        # play the role with a TOTP twin in the same groups.
        twin = users["tour-allowed-totp"]
        self.assertNotIn("realmRoles", twin)
        self.assertEqual(twin["groups"], ["/engineering"])
        self.assertEqual(sorted(c["type"] for c in twin["credentials"]), ["otp", "password"])
        for browser in ("firefox", "webkit"):
            acc = secrets["accounts"][f"user-allowed@{browser}"]
            self.assertEqual(acc["username"], "tour-allowed-totp")
            self.assertEqual(base64.b32decode(acc["totp_seed"]).decode(),
                             json.loads(next(c for c in twin["credentials"] if c["type"] == "otp")["secretData"])["value"])
            self.assertNotIn(acc["password"], res.stdout + res.stderr)
        self.assertNotIn("user-allowed@edge", secrets["accounts"])
        self.assertNotIn("user-allowed@chrome", secrets["accounts"])
        # An unknown role is refused before anything is sent.
        FakeKeycloak.calls = []
        res = self.run_script(ADMIN_PASSWORD, "--security-key", "nobody")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(FakeKeycloak.calls, [])

    def test_nfr_qa_02_prints_group_mappings_and_no_secret(self):
        res = self.run_script()
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = sorted(res.stdout.strip().splitlines())
        self.assertEqual(lines, sorted([
            "tour-system-admins\tSystem Administrator", "tour-policy-admins\tPolicy Administrator",
            "tour-auditors\tAuditor", "tour-access-approvers\tAccess Approver"]))
        secrets = self.load()
        output = res.stdout + res.stderr
        self.assertNotIn(ADMIN_PASSWORD, output)
        for acc in secrets["accounts"].values():
            self.assertNotIn(acc["password"], output)
            self.assertNotIn(acc["totp_seed"], output)

    def test_nfr_qa_02_runs_again_with_new_secrets(self):
        self.assertEqual(self.run_script().returncode, 0)
        first = self.load()
        self.assertEqual(self.run_script().returncode, 0)
        second = self.load()
        for role in ROLES:
            self.assertNotEqual(first["accounts"][role]["password"], second["accounts"][role]["password"])
            self.assertNotEqual(first["accounts"][role]["totp_seed"], second["accounts"][role]["totp_seed"])

    def test_nfr_qa_02_refuses_an_empty_password_and_writes_nothing(self):
        res = self.run_script(password="")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("password is expected on stdin", res.stderr)
        self.assertFalse(os.path.exists(self.out))

    def test_nfr_qa_02_wrong_password_and_failed_import_fail_without_a_file(self):
        res = self.run_script(password="wrong")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("HTTP 401", res.stderr)
        self.assertNotIn("wrong", res.stdout)
        FakeKeycloak.fail_import = True
        res = self.run_script()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("HTTP 500", res.stderr)
        self.assertFalse(os.path.exists(self.out))


if __name__ == "__main__":
    unittest.main()
