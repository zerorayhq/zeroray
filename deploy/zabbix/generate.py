"""Generates zeroray_templates.yaml, the Zabbix 7.0 LTS templates for
ZeroRay (FR-MON-03).

Usage: python3 deploy/zabbix/generate.py deploy/zabbix/zeroray_templates.yaml

Needs PyYAML. UUIDs are derived from template, item and trigger names, so
regenerating keeps them stable and Zabbix updates objects in place on
re-import. zabbix_test.go checks the output against
api/spec/observability.md.
"""
import uuid, yaml, sys

def U(s):
    # Deterministic, but shaped as a version 4 UUID, which Zabbix requires.
    b = bytearray(uuid.uuid5(uuid.NAMESPACE_URL, "zeroray-zabbix/" + s).bytes)
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    return uuid.UUID(bytes=bytes(b)).hex

GROUP = "Templates/Applications"

def http_item(tpl, name, key, url, extra=None):
    d = {"uuid": U(tpl+key), "name": name, "type": "HTTP_AGENT", "key": key, "history": "0",
         "value_type": "TEXT", "trends": "0", "url": url, "verify_peer": "YES", "verify_host": "YES",
         "description": "Raw response; dependent items parse it.",
         "tags": [{"tag": "component", "value": "raw"}]}
    if extra: d.update(extra)
    return d

def dep(tpl, master, name, key, pre, value_type="FLOAT", units="", desc="", triggers=None, tag="health", trends=None):
    d = {"uuid": U(tpl+key), "name": name, "type": "DEPENDENT", "key": key, "delay": "0",
         "value_type": value_type}
    if units: d["units"] = units
    if value_type in ("CHAR", "TEXT"): d["trends"] = "0"
    if desc: d["description"] = desc
    d["preprocessing"] = pre
    d["master_item"] = {"key": master}
    d["tags"] = [{"tag": "component", "value": tag}]
    if triggers: d["triggers"] = triggers
    return d

def prom(pattern, mode="value", arg=""):
    return {"type": "PROMETHEUS_PATTERN", "parameters": [pattern, mode, arg]}

def sum_(pattern):
    # A labeled metric has no series before its first event; count that as 0.
    d = prom(pattern, "function", "sum")
    d["error_handler"] = "CUSTOM_VALUE"
    d["error_handler_params"] = "0"
    return d
def rate(): return {"type": "CHANGE_PER_SECOND", "parameters": [""]}
def discard(): return {"type": "DISCARD_UNCHANGED_HEARTBEAT", "parameters": ["1h"]}
def jp(p, default=None):
    d = {"type": "JSONPATH", "parameters": [p]}
    if default is not None:
        d["error_handler"] = "CUSTOM_VALUE"; d["error_handler_params"] = default
    return d

def trig(tpl, name, expr, prio, desc, recovery=None):
    t = {"uuid": U(tpl+"trigger/"+name), "expression": expr, "name": name, "priority": prio, "description": desc}
    if recovery:
        t["recovery_mode"] = "RECOVERY_EXPRESSION"; t["recovery_expression"] = recovery
    return t

DISPLAY = {"controlplane": "control plane", "dataplane": "data plane", "ray": "ray"}

def common(tpl, short, comp, url_macro, checks):
    T = tpl
    disp = DISPLAY[comp]
    master = f"zeroray.{short}.metrics.get"
    items = [http_item(T, "Get metrics", master, url_macro + "/metrics")]
    for chk in checks:
        key = f"zeroray.{short}.ready[{chk}]"
        items.append(dep(T, master, f"Readiness check {chk}", key,
            [prom(f'zeroray_{comp}_ready{{check="{chk}"}}'), discard()],
            value_type="UNSIGNED", desc=f"1 when the readiness check {chk} passes (zeroray_{comp}_ready).",
            triggers=[trig(T, f"ZeroRay {disp}: readiness check {chk} fails",
                f"last(/{T}/{key})=0", "HIGH", f"The {disp} reports the readiness check {chk} as failing; see /readyz for the reason.")]))
    key = f"zeroray.{short}.certificate.expiry"
    items.append(dep(T, master, "Own mTLS certificate expiry", key,
        [prom(f"zeroray_{comp}_certificate_expiry_timestamp_seconds"), discard()],
        value_type="UNSIGNED", units="unixtime", desc="When the component's own mTLS certificate expires.",
        triggers=[trig(T, f"ZeroRay {disp}: own certificate expires in less than {{$ZERORAY.CERT.EXPIRY.WARN}} days",
            f"last(/{T}/{key})>0 and (last(/{T}/{key})-now())/86400<{{$ZERORAY.CERT.EXPIRY.WARN}}", "WARNING",
            "Component certificates renew automatically; an expiring one means renewal fails.")]))
    key = f"zeroray.{short}.version"
    items.append(dep(T, master, "Version", key, [prom(f"zeroray_{comp}_build_info", "label", "version"), discard()],
        value_type="CHAR", desc="Software version from build_info.", tag="inventory"))
    items.append(dep(T, master, "Goroutines", f"zeroray.{short}.go.goroutines", [prom("go_goroutines")],
        desc="Number of goroutines.", tag="runtime"))
    items.append(dep(T, master, "Resident memory", f"zeroray.{short}.process.rss", [prom("process_resident_memory_bytes")],
        units="B", desc="Resident memory of the process.", tag="runtime"))
    return items, master

def macros(url_macro, url_default, url_desc):
    return [
        {"macro": url_macro, "value": url_default, "description": url_desc},
        {"macro": "{$ZERORAY.CERT.EXPIRY.WARN}", "value": "14", "description": "Days before expiry of the component's own certificate that raise a warning."},
    ]

def template(name, short, desc, items, macro_list, extra=None):
    t = {"uuid": U("template/"+name), "template": name, "name": name, "description": desc,
         "vendor": {"name": "ZeroRay", "version": "7.0-1"},
         "groups": [{"name": GROUP}], "items": items,
         "tags": [{"tag": "class", "value": "application"}, {"tag": "target", "value": "zeroray"}],
         "macros": macro_list}
    if extra: t.update(extra)
    return t

# --- control plane
T = "ZeroRay control plane by HTTP"
items, m = common(T, "cp", "controlplane", "{$ZERORAY.CP.URL}", ["database", "pkcs11", "jobs"])
items += [
    dep(T, m, "Edge links", "zeroray.cp.edge_links", [prom("zeroray_controlplane_edge_links")], value_type="UNSIGNED",
        desc="Established edge links to data plane replicas.", tag="edge",
        triggers=[trig(T, "ZeroRay control plane: no edge link to any data plane", f"max(/{T}/zeroray.cp.edge_links,5m)=0", "HIGH",
            "The control plane holds no edge link, so data planes receive no configuration or decisions.")]),
    dep(T, m, "Admin API requests per second", "zeroray.cp.http.rate", [sum_("zeroray_controlplane_http_requests_total"), rate()], units="rps",
        desc="Admin API and webhook API requests.", tag="api"),
    dep(T, m, "Admin API server errors per second", "zeroray.cp.http.5xx.rate", [sum_('zeroray_controlplane_http_requests_total{code=~"5.."}', ), rate()], units="rps",
        desc="Admin API and webhook API responses with a 5xx status.", tag="api"),
    dep(T, m, "Edge API calls per second", "zeroray.cp.grpc.rate", [sum_("zeroray_controlplane_grpc_requests_total"), rate()], units="rps",
        desc="Edge API calls served.", tag="edge"),
    dep(T, m, "Policy decisions allowed per second", "zeroray.cp.decisions.allow.rate", [prom('zeroray_controlplane_policy_decisions_total{outcome="allow"}'), rate()], units="rps", tag="policy",
        desc="Policy decisions with outcome allow."),
    dep(T, m, "Policy decisions denied per second", "zeroray.cp.decisions.deny.rate", [prom('zeroray_controlplane_policy_decisions_total{outcome="deny"}'), rate()], units="rps", tag="policy",
        desc="Policy decisions with outcome deny."),
    dep(T, m, "Webhook call failures per second", "zeroray.cp.webhook.failure.rate", [sum_('zeroray_controlplane_webhook_calls_total{outcome="failure"}'), rate()], units="rps", tag="policy",
        desc="Failed webhook calls over all endpoints."),
    dep(T, m, "Grants issued per second", "zeroray.cp.grants.rate", [prom("zeroray_controlplane_grants_issued_total"), rate()], units="rps", tag="policy",
        desc="Access grants signed."),
    dep(T, m, "Active sessions (replica)", "zeroray.cp.sessions_active.metric", [prom("zeroray_controlplane_sessions_active")], value_type="UNSIGNED", tag="sessions",
        desc="Active user sessions as seen by the scraped replica."),
    dep(T, m, "SIEM backlog", "zeroray.cp.siem.backlog", [sum_("zeroray_controlplane_siem_backlog_events")], value_type="UNSIGNED", tag="audit",
        desc="Audit events not yet delivered, summed over SIEM destinations."),
    dep(T, m, "Audit events rejected per second", "zeroray.cp.audit.failure.rate", [prom('zeroray_controlplane_audit_events_total{outcome="failure"}'), rate()], units="rps", tag="audit",
        desc="Audit events rejected as invalid."),
    dep(T, m, "Recording integrity failures per second", "zeroray.cp.recording.integrity.rate", [prom("zeroray_controlplane_recording_integrity_failures_total"), rate()], units="rps", tag="recording",
        desc="Replays, streams or exports that failed the recording integrity check (scraped replica).",
        triggers=[trig(T, "ZeroRay control plane: recording integrity check failed", f"max(/{T}/zeroray.cp.recording.integrity.rate,5m)>0", "HIGH",
            "A session recording failed its integrity check (recording.md section 5); the audit log names the recording.")]),
    dep(T, m, "Recordings open", "zeroray.cp.recordings_active", [prom("zeroray_controlplane_recordings_active")], value_type="UNSIGNED", tag="recording",
        desc="Session recordings open on the scraped replica."),
    dep(T, m, "Recording bytes stored per second", "zeroray.cp.recording.bytes.rate", [prom("zeroray_controlplane_recording_bytes_total"), rate()], units="Bps", tag="recording",
        desc="Ciphertext bytes of recordings stored."),
]
S = "zeroray.cp.status.get"
items.append(http_item(T, "Get status", S, "{$ZERORAY.CP.URL}/status.json"))
items += [
    dep(T, S, "Active sessions", "zeroray.cp.sessions_active", [jp("$.sessions_active")], value_type="UNSIGNED", tag="sessions",
        desc="Active user sessions (from /status.json)."),
    dep(T, S, "Open issues", "zeroray.cp.issues_open", [jp("$.issues_open")], value_type="UNSIGNED", tag="health",
        desc="Open dashboard issues; the admin UI dashboard lists them.",
        triggers=[trig(T, "ZeroRay: open issues on the dashboard", f"last(/{T}/zeroray.cp.issues_open)>0", "WARNING",
            "The control plane detected issues (ray offline, certificate expiring, webhook failing, SIEM backlog, revision drift, component down). See the dashboard in the admin UI.")]),
    dep(T, S, "Data planes online", "zeroray.cp.dataplanes.online", [jp("$.dataplanes[?(@.state == 'online')].length()", "0")], value_type="UNSIGNED", tag="health",
        desc="Data plane replicas reporting to the control plane (from /status.json). Replicas that stopped reporting leave the list after 15 minutes when another replica still reports (ADR-0030), so this count, not the discovered items, shows a lost replica that is never replaced.",
        triggers=[trig(T, "ZeroRay: fewer data plane replicas online than usual", f"max(/{T}/zeroray.cp.dataplanes.online,15m)<percentile(/{T}/zeroray.cp.dataplanes.online,1d,50)", "AVERAGE",
            "For 15 minutes fewer data plane replicas reported than the median of the last day. A replica was lost and not replaced. After a deliberate scale-down this clears once the median follows (about 12 hours).")]),
    dep(T, S, "Control plane version", "zeroray.cp.status.version", [jp("$.version"), discard()], value_type="CHAR", tag="inventory",
        desc="Version reported in /status.json."),
]

def lld(kind, label, path_name, protos_extra_macro=None):
    key = f"zeroray.cp.{kind}.discovery"
    proto_state = f"zeroray.cp.{kind}.state[{{#ID}}]"
    sel = f"$.{path_name}[?(@.id == '{{#ID}}')]"
    states = ["online", "offline"] + (["revoked"] if kind == "ray" else [])
    protos = [
        {"uuid": U(T+proto_state), "name": f"{label} {{#NAME}}: state", "type": "DEPENDENT", "key": proto_state, "delay": "0",
         "value_type": "UNSIGNED", "description": f"State of the {label.lower()}: 1 online, 0 offline" + (", 2 revoked." if kind == "ray" else "."),
         "valuemap": {"name": "ZeroRay component state"},
         "preprocessing": [jp(sel + ".state.first()"),
                           {"type": "JAVASCRIPT", "parameters": ["return {'online': 1, 'offline': 0, 'revoked': 2}[value];"]},
                           discard()],
         "master_item": {"key": S},
         "tags": [{"tag": "component", "value": kind}, {"tag": kind, "value": "{#NAME}"}],
         "trigger_prototypes": [trig(T, f"ZeroRay: {label.lower()} {{#NAME}} is offline",
             f"last(/{T}/{proto_state})=0", "HIGH" if kind == "dataplane" else "AVERAGE",
             f"The control plane reports the {label.lower()} as offline.")]},
        {"uuid": U(T+f"zeroray.cp.{kind}.version[{{#ID}}]"), "name": f"{label} {{#NAME}}: version", "type": "DEPENDENT",
         "key": f"zeroray.cp.{kind}.version[{{#ID}}]", "delay": "0", "value_type": "CHAR", "trends": "0",
         "description": f"Software version of the {label.lower()}.",
         "preprocessing": [jp(sel + ".version.first()"), discard()], "master_item": {"key": S},
         "tags": [{"tag": "component", "value": "inventory"}, {"tag": kind, "value": "{#NAME}"}]},
    ]
    macros_ = [{"lld_macro": "{#ID}", "path": "$.id"}, {"lld_macro": "{#NAME}", "path": "$.name"}]
    if kind == "ray":
        macros_.append({"lld_macro": "{#GROUP}", "path": "$.group"})
    return {"uuid": U(T+key), "name": f"{label} discovery", "type": "DEPENDENT", "key": key, "delay": "0",
            "description": f"Discovers {label.lower()}s from /status.json.",
            "item_prototypes": protos, "master_item": {"key": S},
            "lld_macro_paths": macros_, "preprocessing": [jp(f"$.{path_name}")]}

cp = template(T, "cp", "Monitors an ZeroRay control plane through its observability listener: /metrics with Prometheus preprocessing and /status.json, whose data planes and rays are discovered (FR-MON-03). Link it to one host per control plane replica; set {$ZERORAY.CP.URL}.",
    items, macros("{$ZERORAY.CP.URL}", "https://localhost:9090", "Base URL of the control plane's observability listener."),
    {"discovery_rules": [lld("dataplane", "Data plane", "dataplanes"), lld("ray", "Ray", "rays")],
     "valuemaps": [{"uuid": U(T+"valuemap/state"), "name": "ZeroRay component state",
                    "mappings": [{"value": "0", "newvalue": "offline"}, {"value": "1", "newvalue": "online"}, {"value": "2", "newvalue": "revoked"}]}]})

# --- data plane
T = "ZeroRay data plane by HTTP"
items, m = common(T, "dp", "dataplane", "{$ZERORAY.DP.URL}", ["config", "tls"])
items += [
    dep(T, m, "Edge connected", "zeroray.dp.edge_connected", [prom("zeroray_dataplane_edge_connected")], value_type="UNSIGNED", tag="edge",
        desc="1 while at least one edge link is up.",
        triggers=[trig(T, "ZeroRay data plane: no edge link to the control plane", f"max(/{T}/zeroray.dp.edge_connected,2m)=0", "HIGH",
            "The data plane runs on its last configuration snapshot (degraded mode, NFR-HA-02) and fails readiness after 5 minutes.")]),
    dep(T, m, "Requests per second", "zeroray.dp.http.rate", [sum_("zeroray_dataplane_http_requests_total"), rate()], units="rps", tag="proxy",
        desc="Proxied application and portal requests."),
    dep(T, m, "Server errors per second", "zeroray.dp.http.5xx.rate", [sum_('zeroray_dataplane_http_requests_total{code=~"5.."}'), rate()], units="rps", tag="proxy",
        desc="Responses with a 5xx status sent to browsers."),
    dep(T, m, "Ray tunnels", "zeroray.dp.tunnels", [sum_("zeroray_dataplane_tunnels")], value_type="UNSIGNED", tag="tunnel",
        desc="Ray tunnels held by this replica."),
    dep(T, m, "Open streams", "zeroray.dp.streams_open", [sum_("zeroray_dataplane_streams_open")], value_type="UNSIGNED", tag="tunnel",
        desc="Open tunnel streams."),
    dep(T, m, "Stream rejects per second", "zeroray.dp.stream_rejects.rate", [sum_("zeroray_dataplane_stream_rejects_total"), rate()], units="rps", tag="tunnel",
        desc="StreamReject answers."),
    dep(T, m, "Remote sessions", "zeroray.dp.remote_sessions", [sum_("zeroray_dataplane_remote_sessions")], value_type="UNSIGNED", tag="remote",
        desc="Open remote session channels."),
    dep(T, m, "Grant renewal failures per second", "zeroray.dp.grant_renewals.failure.rate", [prom('zeroray_dataplane_grant_renewals_total{outcome="failure"}'), rate()], units="rps", tag="policy",
        desc="Failed RenewGrant calls."),
    dep(T, m, "Recording chunk failures per second", "zeroray.dp.recording_chunks.failure.rate", [prom('zeroray_dataplane_recording_chunks_total{outcome="failure"}'), rate()], units="rps", tag="recording",
        desc="Recording chunks that failed to store."),
    dep(T, m, "Audit events dropped per second", "zeroray.dp.audit_dropped.rate", [sum_("zeroray_dataplane_audit_events_dropped_total"), rate()], units="rps", tag="audit",
        desc="Audit events the data plane dropped (refused by the control plane or buffer full).",
        triggers=[trig(T, "ZeroRay data plane: audit events dropped", f"max(/{T}/zeroray.dp.audit_dropped.rate,5m)>0", "HIGH",
            "Events are missing from the audit log (FR-AUD-01); the data plane log names them and the reason.")]),
]
dp = template(T, "dp", "Monitors an ZeroRay data plane replica through its observability listener (/metrics with Prometheus preprocessing, FR-MON-03). Set {$ZERORAY.DP.URL}.",
    items, macros("{$ZERORAY.DP.URL}", "https://localhost:9090", "Base URL of the data plane's observability listener."))

# --- ray
T = "ZeroRay ray by HTTP"
items, m = common(T, "con", "ray", "{$ZERORAY.CON.URL}", ["tunnel", "config"])
items += [
    dep(T, m, "Tunnels", "zeroray.con.tunnels", [prom("zeroray_ray_tunnels")], value_type="UNSIGNED", tag="tunnel",
        desc="Established tunnels to data planes.",
        triggers=[trig(T, "ZeroRay ray: no tunnel to any data plane", f"max(/{T}/zeroray.con.tunnels,2m)=0", "HIGH",
            "The ray cannot reach any data plane; applications behind it are unreachable.")]),
    dep(T, m, "Open streams", "zeroray.con.streams_open", [sum_("zeroray_ray_streams_open")], value_type="UNSIGNED", tag="tunnel",
        desc="Open streams."),
    dep(T, m, "Stream rejects per second", "zeroray.con.stream_rejects.rate", [sum_("zeroray_ray_stream_rejects_total"), rate()], units="rps", tag="tunnel",
        desc="Streams rejected."),
    dep(T, m, "Streams accepted in degraded grace per second", "zeroray.con.grace_streams.rate", [sum_("zeroray_ray_grace_streams_total"), rate()], units="rps", tag="tunnel",
        desc="Streams accepted with a grant in its degraded grace period (IF-5 section 2.3, ADR-0042): the ray has no recent configuration from the control plane.",
        triggers=[trig(T, "ZeroRay ray: accepting streams in degraded grace", f"max(/{T}/zeroray.con.grace_streams.rate,5m)>0", "WARNING",
            "The ray accepts grants past their expiry because it has no recent configuration from the control plane, for example after a broken edge link or a data plane that withholds configuration (ADR-0042). Check the edge links, the data planes and the control plane.")]),
    dep(T, m, "Target dial failures per second", "zeroray.con.dial_failures.rate", [sum_("zeroray_ray_target_dial_failures_total"), rate()], units="rps", tag="target",
        desc="Failed connections to targets."),
    dep(T, m, "Bytes copied per second", "zeroray.con.stream_bytes.rate", [sum_("zeroray_ray_stream_bytes_total"), rate()], units="Bps", tag="tunnel",
        desc="Bytes copied in both directions."),
    dep(T, m, "Configuration revision", "zeroray.con.config_revision", [prom("zeroray_ray_config_revision"), discard()], value_type="UNSIGNED", tag="config",
        desc="Revision of the loaded signed configuration."),
]
con = template(T, "con", "Monitors an ZeroRay ray through its observability listener (/metrics with Prometheus preprocessing, FR-MON-03). Set {$ZERORAY.CON.URL}.",
    items, macros("{$ZERORAY.CON.URL}", "https://localhost:9090", "Base URL of the ray's observability listener."))

doc = {"zabbix_export": {"version": "7.0",
    "template_groups": [{"uuid": U("group/"+GROUP), "name": GROUP}],
    "templates": [cp, dp, con]}}

class D(yaml.SafeDumper): pass
def str_rep(d, s):
    return d.represent_scalar("tag:yaml.org,2002:str", s, style="'" if (s == "" or s[0] in "{$[*&!%@`'\"" or ":" in s or s in ("0","1","2","YES","NO") or s.replace('.','',1).isdigit() or '#' in s) else None)
D.add_representer(str, str_rep)
out = "# Zabbix 7.0 LTS templates for ZeroRay (FR-MON-03). Generated by generate.py;\n# edit that file and regenerate. zabbix_test.go checks this file against\n# api/spec/observability.md.\n" + yaml.dump(doc, Dumper=D, sort_keys=False, allow_unicode=True, width=1000)
open(sys.argv[1], "w").write(out)
