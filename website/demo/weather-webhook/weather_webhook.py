"""Example ZeroRay webhook: allow access only while the sun shines.

A demonstration of the policy webhook rule (IF-9, FR-POL-05): ZeroRay asks this service for a verdict,
the service asks a weather source and answers allow or deny. Swap the weather for your EDR, HR system,
ticketing tool or any other source of truth.

    WEBHOOK_SECRET=<hmac_secret of the endpoint> TLS_CERT=cert.pem TLS_KEY=key.pem PORT=8443 \
        python3 weather_webhook.py

ZeroRay calls webhook endpoints over HTTPS only; give the endpoint the certificate's CA in ca_bundle_pem
when it is not publicly trusted. CALLBACK_URL overrides where pushed verdicts go (default: the
callback_url ZeroRay sends). CONTROLPLANE_CA trusts the control plane's certificate for pushes.

Configure the webhook endpoint in ZeroRay with a URL such as
    https://<host>:8443/verdict?city=seville
Optional query parameters: lat and lon instead of city, rule=sunny|dry|warm (default sunny).

Offline demos: WEATHER_FILE=weather.json reads the current weather from a local file instead.
Weather data: Open-Meteo (https://open-meteo.com), free for non-commercial use, no key needed.
This is example code for demos, not a production service.
"""
import hashlib
import hmac
import json
import os
import ssl
import threading
import time
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = os.environ.get("WEBHOOK_SECRET", "").encode()
TTL = int(os.environ.get("VERDICT_TTL", "60"))
FIXED = os.environ.get("WEATHER_FILE", "")  # use a local file instead of Open-Meteo (offline demos)
CITIES = {
    "prague": (50.08, 14.42), "berlin": (52.52, 13.41), "vienna": (48.21, 16.37), "seville": (37.39, -5.98),
    "bergen": (60.39, 5.32), "london": (51.51, -0.13), "rome": (41.90, 12.50), "sofia": (42.70, 23.32),
    "bucharest": (44.43, 26.10), "chisinau": (47.01, 28.86), "dublin": (53.35, -6.26), "athens": (37.98, 23.73),
}
# WMO weather codes: 0 clear, 1 mainly clear, 2 partly cloudy, 3 overcast, 45-48 fog, 51+ precipitation.
CODES = {0: "clear sky", 1: "mainly clear", 2: "partly cloudy", 3: "overcast", 45: "fog", 48: "fog",
         51: "drizzle", 53: "drizzle", 55: "drizzle", 61: "rain", 63: "rain", 65: "heavy rain",
         71: "snow", 73: "snow", 75: "heavy snow", 80: "showers", 81: "showers", 82: "heavy showers",
         95: "thunderstorm"}
_seen, _cache = {}, {}
_users = {}  # (idp_id, subject) -> (callback_url, endpoint_id, query) of the last request, for pushes
_lock = threading.Lock()


def weather(lat, lon):
    if FIXED:  # demo feed: a local JSON file such as {"weather_code": 0, "temperature_2m": 21}
        with open(FIXED, encoding="utf-8") as fh:
            return json.load(fh)
    key = (round(lat, 2), round(lon, 2))
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < 300:
        return hit[1]
    url = ("https://api.open-meteo.com/v1/forecast?current=weather_code,temperature_2m,is_day"
           f"&latitude={lat}&longitude={lon}")
    with urllib.request.urlopen(url, timeout=5) as resp:
        cur = json.load(resp)["current"]
    _cache[key] = (time.time(), cur)
    return cur


def decide(query):
    city = query.get("city", ["prague"])[0].lower()
    if "lat" in query and "lon" in query:
        lat, lon, place = float(query["lat"][0]), float(query["lon"][0]), "the configured place"
    elif city in CITIES:
        (lat, lon), place = CITIES[city], city.title()
    else:
        return "deny", f"unknown city {city!r}"
    rule = query.get("rule", ["sunny"])[0]
    cur = weather(lat, lon)
    code, temp = int(cur["weather_code"]), float(cur["temperature_2m"])
    sky = CODES.get(code, f"weather code {code}")
    ok = {"sunny": code <= 1, "dry": code < 51, "warm": temp >= 15}.get(rule, False)
    return ("allow" if ok else "deny"), f"{sky}, {temp:.0f} °C in {place} (rule: {rule})"


def signed(headers, body):
    if not SECRET:
        return True  # demo without a secret; never run it like this outside a demo
    ts, did = headers.get("Zeroray-Webhook-Timestamp", ""), headers.get("Zeroray-Webhook-Id", "")
    try:
        if abs(time.time() - int(ts)) > 300:
            return False
    except ValueError:
        return False
    if did in _seen:
        return False
    msg = b"zeroray-webhook-v1\n" + ts.encode() + b"\n" + did.encode() + b"\n" + body
    want = "v1=" + hmac.new(SECRET, msg, hashlib.sha256).hexdigest()
    ok = any(hmac.compare_digest(want, v) for v in headers.get("Zeroray-Webhook-Signature", "").split())
    if ok:
        now = time.time()
        for k in [k for k, t in _seen.items() if now - t > 600]:
            del _seen[k]
        _seen[did] = now
    return ok


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        if url.path == "/healthz":
            return self._send(200, {"ok": True})
        if url.path == "/verdict":  # preview in a browser: what would the verdict be now?
            try:
                verdict, reason = decide(urllib.parse.parse_qs(url.query))
            except Exception as exc:  # noqa: BLE001
                return self._send(503, {"error": f"weather source unavailable: {exc}"})
            return self._send(200, {"verdict": verdict, "reason": reason})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        url = urllib.parse.urlparse(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if url.path != "/verdict":
            return self._send(404, {"error": "not found"})
        if not signed(self.headers, body):
            return self._send(401, {"error": "bad signature"})
        req = json.loads(body or b"{}")
        try:
            verdict, reason = decide(urllib.parse.parse_qs(url.query))
        except Exception as exc:  # noqa: BLE001 - weather source down: let on_error decide
            print(f"weather lookup failed: {exc}", flush=True)
            return self._send(503, {"error": "weather source unavailable"})
        u = req.get("user") or {}
        if u.get("idp_id") and u.get("subject") and (req.get("callback_url") or os.environ.get("CALLBACK_URL")):
            with _lock:
                _users[(u["idp_id"], u["subject"])] = (req.get("callback_url", ""), req.get("endpoint_id", ""), url.query)
        user = u.get("display_name", "someone")
        app = (req.get("application") or {}).get("name", "an application")
        print(f"{user} -> {app}: {verdict} ({reason})", flush=True)
        self._send(200, {"verdict": verdict, "ttl": TTL, "reason": reason})


def push(callback, endpoint_id, idp_id, subject, verdict, reason):
    body = json.dumps({"user": {"idp_id": idp_id, "subject": subject}, "verdict": verdict,
                       "ttl": TTL, "reason": reason}).encode()
    ts, did = str(int(time.time())), str(uuid.uuid4())
    sig = hmac.new(SECRET, b"zeroray-webhook-v1\n" + ts.encode() + b"\n" + did.encode() + b"\n" + body,
                   hashlib.sha256).hexdigest()
    req = urllib.request.Request(callback, data=body, method="POST", headers={
        "Content-Type": "application/json", "Zeroray-Webhook-Endpoint": endpoint_id,
        "Zeroray-Webhook-Id": did, "Zeroray-Webhook-Timestamp": ts, "Zeroray-Webhook-Signature": "v1=" + sig})
    ctx = ssl.create_default_context(cafile=os.environ.get("CONTROLPLANE_CA") or None)
    if os.environ.get("PUSH_INSECURE") == "1":  # demo clusters with self-signed certificates only
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
        return resp.status


def watch():
    """With WEATHER_FILE: when the weather changes, push the new verdict for every user seen so far."""
    last = None
    while True:
        time.sleep(2)
        try:
            mtime = os.path.getmtime(FIXED)
        except OSError:
            continue
        if last is not None and mtime != last:
            with _lock:
                users = dict(_users)
            for (idp_id, subject), (callback, endpoint_id, query) in users.items():
                callback = os.environ.get("CALLBACK_URL") or callback
                try:
                    verdict, reason = decide(urllib.parse.parse_qs(query))
                    status = push(callback, endpoint_id, idp_id, subject, verdict, reason)
                    print(f"pushed {verdict} for {subject} ({reason}): HTTP {status}", flush=True)
                except Exception as exc:  # noqa: BLE001
                    print(f"push failed: {exc}", flush=True)
        last = mtime


if __name__ == "__main__":
    if FIXED and SECRET:
        threading.Thread(target=watch, daemon=True).start()
    server = ThreadingHTTPServer(("", int(os.environ.get("PORT", "8090"))), Handler)
    if os.environ.get("TLS_CERT"):  # ZeroRay calls webhook endpoints over HTTPS only
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(os.environ["TLS_CERT"], os.environ["TLS_KEY"])
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
