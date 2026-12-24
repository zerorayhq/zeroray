# Connecting a syslog receiver over TLS

Sources: specification section 5.10, FR-AUD-03, FR-AUD-04, NFR-SEC-01, IF-8
([`api/spec/audit-cef-mapping.md`](../../api/spec/audit-cef-mapping.md)), ADR-0037, ADR-0081; issue #266.

This guide sets up a syslog receiver that accepts the ZeroRay SIEM export over TLS, connects it to ZeroRay, and
checks both that events arrive and that the signed audit checkpoints in the receiver match the stored chain. It
uses syslog-ng and rsyslog as examples; any receiver that reads RFC 5424 messages with RFC 5425 framing over TLS
1.3 works the same way. Background on the audit log, the export and its behaviour is in [siem.md](siem.md).

The two receiver configurations below are the ones the automated test `TestRealReceiverTLS_FR_AUD_04` runs
against the upstream syslog-ng and rsyslog images on every CI run
([`internal/controlplane/audit/siem/testdata/receivers/`](../../internal/controlplane/audit/siem/testdata/receivers/)).

## 1. What ZeroRay sends

- RFC 5424 syslog over TCP with TLS (`tcp_tls`, default port 6514), framed by octet counting (RFC 5425). UDP is
  available but unencrypted, unconfirmed and never counts as an anchor; use it only where nothing else is possible.
- TLS 1.3. The receiver must offer TLS 1.3.
- The control plane authenticates the receiver: the receiver's certificate must chain to the CA you give the
  destination and carry the destination's server name (or host) in its subject alternative names. The control
  plane does not present a client certificate.
- One event per message, in CEF or the key-value format. The application name is `zeroray`, the message ID is the
  signature ID (`<class>.<action>`, for example `access.deny` or `system.checkpoint`) and the structured data is
  empty (`-`).
- A `system.checkpoint` message carries the signer's certificate chain and is a few kilobytes long. Allow messages
  of at least 64 KiB on the receiver, or checkpoints are cut and cannot be compared.
- Delivery is at least once and in chain order per destination. After a reconnect an event can arrive twice;
  deduplicate on the event ID (`id` in the key-value format, `externalId` in CEF).

## 2. Certificate for the receiver

Use a certificate from your own PKI for the receiver's DNS name. For a lab, a throwaway CA does:

```sh
# CA (keep ca.key offline in anything but a lab)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout ca.key -out ca.crt -subj "/CN=SIEM receiver CA" -days 825
# Receiver key and certificate for siem.example.com
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout server.key -out server.csr -subj "/CN=siem.example.com"
printf 'subjectAltName=DNS:siem.example.com\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 397 -extfile server.ext
```

Install `server.key` (readable only by the syslog daemon) and `server.crt` on the receiver. `ca.crt` goes into
the ZeroRay destination (section 4), and rsyslog wants it on the receiver as well.

## 3. Receiver configuration

Both examples write one event per line to `/var/log/zeroray/siem.log`: the time, the sending host, the application
name, the message ID, then the CEF or key-value message unchanged. That file is also the input for the checkpoint
comparison in section 6. Forward the same messages into your SIEM's index as usual; keep the raw message intact.

### syslog-ng

Tested with syslog-ng 4.10. Put this in `syslog-ng.conf` (or a file under `conf.d/`), with the key and certificate
paths of your installation:

```text
@version: 4.10

options {
  log-msg-size(65536);
  keep-hostname(yes);
  frac-digits(3);
};

source s_zeroray {
  # syslog() reads RFC 5424 with octet-counting framing (RFC 5425).
  syslog(
    port(6514)
    transport("tls")
    tls(
      key-file("/etc/zeroray-siem/server.key")
      cert-file("/etc/zeroray-siem/server.crt")
      # ZeroRay authenticates the receiver, not the other way round.
      peer-verify(optional-untrusted)
    )
  );
};

destination d_zeroray {
  file("/var/log/zeroray/siem.log"
    create-dirs(yes)
    template("${ISODATE} ${HOST} ${PROGRAM} ${MSGID} ${MSG}\n"));
};

log { source(s_zeroray); destination(d_zeroray); };
```

`peer-verify(optional-untrusted)` is needed because ZeroRay sends no client certificate. Restrict who may connect
with a firewall rule for the control plane's egress addresses instead.

### rsyslog

Tested with rsyslog 8.2610 and its OpenSSL network stream driver (`lmnsd_ossl`; the package is usually called
`rsyslog-openssl`). The GnuTLS driver (`gtls`) works the same way with `defaultNetstreamDriver="gtls"`. Put this in
`/etc/rsyslog.d/zeroray.conf`, or merge the `global()` settings into an existing `global()` block:

```text
global(
  maxMessageSize="64k"
  defaultNetstreamDriver="ossl"
  defaultNetstreamDriverCAFile="/etc/zeroray-siem/ca.crt"
  defaultNetstreamDriverCertFile="/etc/zeroray-siem/server.crt"
  defaultNetstreamDriverKeyFile="/etc/zeroray-siem/server.key"
)

# TLS only (mode 1); no client certificate is expected (anon).
# Octet-counted framing (RFC 5425) is on by default.
module(load="imtcp" streamDriver.name="ossl" streamDriver.mode="1" streamDriver.authMode="anon")
input(type="imtcp" port="6514" ruleset="zeroray")

template(name="zeroray_line" type="string"
  string="%timereported:::date-rfc3339% %hostname% %app-name% %msgid% %msg%\n")

ruleset(name="zeroray") {
  action(type="omfile" file="/var/log/zeroray/siem.log" template="zeroray_line")
}
```

`maxMessageSize` must come before the `imtcp` module is loaded. If rsyslog already loads `imtcp` for other
inputs, add the stream driver parameters to that `module()` line instead of loading it twice.

### Check the listener

From a host that trusts `ca.crt`:

```sh
openssl s_client -connect siem.example.com:6514 -servername siem.example.com \
  -CAfile ca.crt -tls1_3 -verify_return_error </dev/null
```

The output must end with `Verify return code: 0 (ok)` and show `TLSv1.3`.

## 4. Connect ZeroRay

**Network.** The control plane opens the connection. With the Helm chart, add the receiver's port to the
control plane's egress ports, for example `--set-json 'controlplane.networkPolicy.externalEgressPorts=[443,6514]'`,
and open the same path in any firewall between the management network and the receiver.

**Destination.** As System Administrator, in the admin UI under *Audit > SIEM export* or through the Admin API
(conventions for `$ADMIN` and `$TOKEN` in [README.md](README.md)). Use the key-value format for at least one
destination: it carries every field, including `prev_hash`, `hash` and the complete checkpoint `details`, which
makes the checkpoint comparison exact (section 6). Add a second destination in CEF if your SIEM prefers it.

```sh
jq -n --rawfile ca ca.crt '{
  name: "soc-syslog-kv",
  host: "siem.example.com",
  port: 6514,
  transport: "tcp_tls",
  format: "kv",
  tls: { server_name: "siem.example.com", ca_bundle_pem: $ca }
}' | curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data-binary @- "$ADMIN/siem-destinations"
```

`tls.server_name` is the name checked against the receiver's certificate; without it the host is used.
`ca_bundle_pem` may hold several PEM certificates (for example during a CA change). Leave out `classes` to export
all four classes; checkpoints are sent to every destination whatever its classes. A new destination starts at the
current end of the audit chain: earlier events are not sent.

## 5. Verify delivery

1. Cause an event, for example sign in to the admin UI or change any setting. Every administrative change is an
   `admin` event.
2. Look at the destination:

   ```sh
   curl -sS -H "Authorization: Bearer $TOKEN" "$ADMIN/siem-destinations/$ID" | jq .delivery
   ```

   `last_sent_at` and `last_event_id` move, `lag_events` drops to 0 and `last_error` is `null`. The admin UI shows
   the same as *Events not yet sent*, *Last sent* and *Last error*.
3. On the receiver, the event is in the file:

   ```sh
   grep -F "$EVENT_ID" /var/log/zeroray/siem.log
   ```

   Take the event ID from `GET $ADMIN/audit-events` or the admin UI's audit log.

If nothing arrives, `last_error` names the cause:

| `last_error` mentions | Cause and fix |
| --- | --- |
| `certificate signed by unknown authority` | `ca_bundle_pem` does not hold the CA that issued the receiver's certificate (or an intermediate is missing on the receiver) |
| `certificate is valid for ..., not ...` | `tls.server_name` (or the host) is not in the certificate's subject alternative names |
| `protocol version` | The receiver does not offer TLS 1.3 |
| `connection refused`, `i/o timeout` | Listener not running, wrong port, or the network path (egress ports, firewall) is closed |

Nothing is lost while a destination fails: events wait in the database and are sent in order once the receiver
is reachable. The SIEM backlog metric and its alert show a destination that stays behind ([monitoring.md](monitoring.md)).

## 6. Verify the audit checkpoints

The control plane writes a signed checkpoint (`system.checkpoint`) every hour and after every pruning run; the
interval is the setting `audit.checkpoint_interval` ([siem.md](siem.md#checkpoint-interval)). A copy
of the checkpoints outside the deployment is what makes later tampering with the stored chain detectable
(ADR-0081, [siem.md](siem.md#anchor-the-audit-checkpoints-outside-the-deployment)).

1. **Wait for a checkpoint.** Within one checkpoint interval of creating the destination, the receiver holds one:

   ```sh
   grep -c ' system.checkpoint ' /var/log/zeroray/siem.log
   ```

   Until then, and whenever the newest checkpoint has not reached a TLS destination within 15 minutes, the
   dashboard (`GET $ADMIN/issues`) shows the warning issue `audit_anchor`. It resolves by itself.
2. **Compare the copy with the stored chain.** Copy the receiver's file (or a SIEM search for
   `system.checkpoint`, exported one event per line) to a host with cluster access and run the comparison in the
   control plane container. The file may contain other events and both formats; only the checkpoints are read.

   ```sh
   kubectl -n zeroray-controlplane exec -i deploy/zeroray-controlplane -c controlplane -- \
     controlplane audit verify-anchors - < siem.log
   ```

   The control plane image is distroless and has no shell (ADR-0086): run the binary directly and feed the file
   on standard input as shown; `kubectl cp` and `sh -c` do not work.

   The command prints a JSON report and exits with status 0 only when the copy anchors the chain:

   ```json
   {
     "valid": true,
     "checked": 1,
     "anchored": 1,
     "newest_anchored_id": "...",
     "newest_anchored_time": "...",
     "unanchored": 0,
     "chain": { "valid": true, "checked_events": 1234 }
   }
   ```

   - `anchored` checkpoints of the copy are in the stored chain unchanged; at least one is needed.
   - `mismatches` lists every checkpoint that differs or is missing from the stored chain (for example
     `hash_mismatch`). Treat any mismatch as a security incident: the stored audit log no longer matches what the
     SIEM received.
   - `pruned` lists checkpoints that retention removed legitimately; they prove nothing either way.
   - `unanchored` counts stored checkpoints newer than the newest one in the copy, the part of the chain the copy
     cannot vouch for yet. It should be 0 or 1 when the copy is current.
   - `chain` is the verification of the whole stored chain, the same as `GET $ADMIN/audit-events:verify`.
3. **Keep it up.** Keep the checkpoints in storage that ZeroRay administrators cannot change, for at least the
   audit retention (default 400 days), and repeat the comparison after every restore, upgrade or suspected
   compromise, and regularly, for example monthly.

A CEF copy works too, but CEF may shorten long `details`, so its checkpoints are compared by event ID and hash
only. Prefer the key-value destination's copy for the comparison.

## 7. How this is tested

`TestRealReceiverTLS_FR_AUD_04` in [`internal/controlplane/audit/siem/receiver_test.go`](../../internal/controlplane/audit/siem/receiver_test.go)
runs in the normal CI test job (`make test`, PostgreSQL and the receivers in Docker). For syslog-ng and rsyslog
each, with the configurations of section 3 and a certificate from a CA generated for the run, it:

- exports through key-value and CEF destinations over TLS and checks that every event arrives in chain order and
  parses with an independent CEF parser and a key-value extractor;
- checks that the signed checkpoint arrives in both formats and that the receiver's file, compared with the same
  code as `controlplane audit verify-anchors`, anchors the stored chain, while a copy with a changed checkpoint
  hash does not;
- checks that a destination with a CA that did not issue the receiver's certificate, and one with another server
  name, deliver nothing and report a certificate error.

The feature tour's SIEM scenarios (`test/e2e/tour/scenarios/siem/`) cover delivery from a full installation on k3d
to the tour kit's syslog sink over TLS.

## Status

- Receiver examples for syslog-ng and rsyslog, the delivery and checkpoint checks above, and their automated test
  (issue #266) are on `main`.
- The checkpoint comparison in a full k3d installation (`siem.checkpoint-anchoring` in the feature tour) is an active
  feature: it creates a key-value destination to the tour kit's sink, waits up to 6 minutes for the next checkpoint
  and runs `controlplane audit verify-anchors` on the copy and on an altered copy. The k3d installation sets the
  checkpoint interval to 2 minutes (`controlplane.audit.checkpointInterval`) for it.
