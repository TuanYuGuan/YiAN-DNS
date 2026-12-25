English | [简体中文](README.md) | [YiANDNSWiki(English)](https://www.yiancloud.com.cn/yiandns_english_wiki) | [YiANDNSWiki(中文)](https://www.yiancloud.com.cn/yiandns_chinese_wiki) | [Software Privacy Policy](https://www.yiancloud.com.cn/yiandns-rivacy)

# 易安云网联DNS网关系统(YiANDNS) (v1.2.0-RC.2 Marhaba)

A production-grade DNS server: dual-stack UDP/TCP listeners, DoT/DoH/DoQ plus YiAN-Link encrypted transport, ad/tracker filtering, per-client group policies with Split DNS, frequency-aware dynamic-TTL caching, multi-upstream load balancing / trend prediction / parallel requests with circuit breaking and fail-safe degradation, query logging and home-page performance monitoring, a Web admin REST API, and ServiceLoader plugin extensions.

- **Version**: v1.2.0-RC.2 Marhaba
- **Runtime**: JDK 21+ (built with `--release 21`)
- **Layout**: Maven multi-module — 1 parent POM + 11 code modules, 12 reactor projects in total

## Release Codename

- Releases from **v1.0.0** through **v1.2.20** share the release codename **Marhaba**; the current version is `v1.2.0-RC.2 Marhaba`. The codename is used for release presentation only (README, startup banner), while the Maven `pom` and manifest build version remain the plain semantic version `1.2.0-RC.2` (spaces and quotes are not permitted in semantic versions).

---

## Software Privacy Policy

YiANDNS firmly believes that the evolution of underlying network infrastructure cannot advance without data feedback from real-world environments. To continuously optimize the performance of its "Calculus-based Adaptive Scheduling Algorithm" and "Temperature-Aware Caching" under complex networks, YiANDNS ships with a minimalist Telemetry module.

> **Our commitment**: no DNS query records, IP addresses, or plaintext hardware identifiers are ever collected. All reported data undergoes strict one-way SHA-256 anonymization and is used solely for system performance diagnostics and algorithm tuning.

YiANDNS follows a single policy for all editions: **enabled by default + explicit first-login notice + one-click disable + stop transmitting immediately upon disable**. Community and licensed editions share the same switch in the admin console:

### Defaults and First-Login Notice

- **Community Edition (default)**: anonymous telemetry is enabled by default and reports a minimal aggregate set every 15 minutes. On the first admin login, a privacy notice is shown once (what is reported, what is not, and how to disable); after confirmation, `telemetryNoticeSeen` is persisted per instance and the notice is never shown again (mutually exclusive with the first-login forced password change).
- **Level-2 Compliance (`compliance.level2Enabled: true`)**: telemetry is **disabled by default** under data-minimization rules. Administrators may still explicitly enable it in the settings page; each toggle is recorded as audit event `TELEMETRY_ENABLED` / `TELEMETRY_DISABLED`. Explicit `telemetryEnabled` values already stored in `data/license.json` are always preserved on upgrade.

### One-Click Disable, Immediate Stop

Open **API Settings → License Status → Allow Telemetry** and switch it off — **hot-applied, no restart required**: the periodic scheduler is cancelled and in-flight uploads are quiesced before the PUT returns; no device code is generated (`data/instance.uuid` is neither created anew nor deleted), no metric snapshot is read, no payload is built, and no HTTP request is sent. Existing DNS metric counters (dashboard scope) remain intact.

> The sole telemetry configuration key is `telemetryEnabled` in `data/license.json`; no second configuration set is introduced. Reported fields are client version, JVM version, device code (first 32 hex chars of SHA-256 over MAC and OS features), total/blocked query counts, peak QPS, latency P50/P95/P99/P999, uptime and timestamp — never domain names or client IPs.

We deeply understand that "trust" is the soul of network protocols. YiANDNS is committed to building transparent, trustworthy underlying network infrastructure with pure Java and mathematics. For the exact fields collected by telemetry and the security mechanisms behind them, please refer to the complete [Software Privacy Policy](https://www.yiancloud.com.cn/yiandns-rivacy).

> Documentation sync note: this telemetry policy has been updated; the current release Wiki (`Documents/现行版本版本Wiki/YiANDNS-Wiki-v1.2.0-Beta.5.docx` etc.) is **pending Wiki sync**.

---

## Quick Start

> ⚠️ **Security notice**: the Web admin ships with default credentials `admin` / `admin` (see `web.adminPassword` in the sample config).
> Before exposing this service to the public internet or any untrusted network, **change the default password** and lock `web.bindAddress` down to a trusted subnet.

### Level-2 Compliance Admin HTTPS

When `compliance.level2Enabled` is enabled, the admin plane is forced to listen on `127.0.0.1` only and requires HTTPS. Choose one:

- **Built-in HTTPS**: set `web.tls.certFile` / `web.tls.keyFile` (X.509 PEM chain + unencrypted PKCS#8 private key); `HttpsServer` terminates TLS after restart.
- **Reverse proxy**: set `web.tls.terminatedByProxy: true`; Nginx/Apache terminates TLS and forwards to `127.0.0.1:8080`, and must set `X-Forwarded-Proto: https`.

If neither a certificate nor proxy mode is configured, **startup fails** (never silently falls back to plaintext). All
responses carry `Strict-Transport-Security: max-age=31536000; includeSubDomains` while compliance is on. Disable the
compliance switch and restart to restore the original plaintext HTTP listener.
Proxy example: `proxy_pass http://127.0.0.1:8080; proxy_set_header X-Forwarded-Proto https;`

### 1. Get the Release

- If a Release is published: grab the prebuilt `dns-proxy-1.2.0-RC.2.jar` from the **Releases** page on the project host (AtomGit) — no local build required.
- If no Release is out yet, or you need a custom build: follow "Building from Source" below.

> `.gitignore` excludes `target/` and `*.jar`; build artifacts never ship with the source. After `git clone`, build it yourself to produce the executable jar.

### 2. Run

```powershell
# Start with the sample config (DNS on 0.0.0.0:53, Web admin on 127.0.0.1:8080)
java -jar "dns-proxy\target\dns-proxy-1.2.0-RC.2.jar" "config\config.example.yaml"

# With no arguments, the launcher auto-detects config.yaml / config.yml / config.json
# in the working directory; if none exist, it falls back to built-in defaults.
```

### 3. Verify & Access

```powershell
# Query the local DNS
nslookup baidu.com 127.0.0.1
```

| Entry point | Address | Notes |
|------|------|------|
| DNS data plane | `0.0.0.0:53` (UDP + TCP) | Sample-config default; change to any free port |
| Secure transport | DoT `853` / DoH `443` / DoQ `853` / YiAN-Link `6833` | Opt-in (see config `server.dot/doh/doq`, `yianlink`); drop certs into `TLS/` under the working directory. DoT/DoH minimum TLS is configurable (default TLSv1.3; drop to TLSv1.2 only as a legacy-client transition), DoT never negotiates ALPN, and only modern ECDHE/AEAD suites are offered at any version. JDK security properties stay untouched (SSLv3/TLSv1/TLSv1.1 blocked forever). With `server.hostname` set, startup validates that the certificate covers that domain and prints client connection hints in the banner. YiAN-Link is a private encrypted transport (AES-256-GCM + PSK) counted under the `YIANLINK` protocol key |
| Web admin | http://127.0.0.1:8080 | Default `admin` / `admin`, login page at `/index.html` |
| Comprehensive logs | `data/yiandns.db` (query_logs / audit_logs / error_logs / runtime_logs / slow_logs) | SQLite async batch flush; time retention + hard row caps for error/slow logs |

### 4. Docker / Container Deployment (device identity persistence)

Community-edition telemetry identifies an instance by `data/instance.uuid`: on first start it
hashes the physical NIC MAC addresses plus `os.arch` / `os.name` with SHA-256 and keeps the
first 32 hex chars; when no MAC is reachable (containers), it falls back to
`UUID.randomUUID()`. The file and payload contain only the hash — never the MAC, hostname,
or client IP. Reports carry `uuidCode` in the JSON body and `X-Client-UUID` in the header,
so `Authorization: Bearer <API Key>` is no longer required for the community edition.
When telemetry is disabled, `instance.uuid` is never generated (an existing file is kept, not deleted) and the switch takes effect hot without a restart; device codes are created only on instances with telemetry enabled.

> ⚠️ **If deployed with Docker, mount the `data/` directory if you want the device identity
> to stay stable.** Without it, recreating/upgrading the container loses `instance.uuid`,
> a new device code is generated, and the API-Server console will show one host as multiple
> `设备_xxxxxx` entries.

```bash
docker run -d --name yiandns \
  -p 53:53/udp -p 53:53/tcp -p 8080:8080 \
  -v /opt/yiandns/data:/app/data \
  -v /opt/yiandns/config:/app/config \
  -v /opt/yiandns/TLS:/app/TLS \
  yiandns/dns-proxy:1.2.0-RC.2
```

`data/` also holds `yiandns.db`, `license.json`, and other runtime state, so mounting it
keeps device identity, statistics, and logs across restarts, power loss, and container rebuilds.

### 5. Graceful Shutdown

Press `Ctrl+C` in the foreground to fire the shutdown hook: stop Web admin → DoQ/DoH/DoT secure transport → UDP/TCP listeners → drain in-flight queries (default 500ms) → stop plugins → close upstream connection pools → flush query-log buffers.

---

## CLI & Exit Codes

```
java -jar dns-proxy-1.2.0-RC.2.jar [path/to/config]
```

| Exit code | Constant | Meaning |
|--------|------|------|
| 0 | EXIT_OK | Clean shutdown |
| 1 | EXIT_STARTUP_FAILURE | Startup failure (all upstreams invalid, unexpected exceptions, etc.) |
| 2 | EXIT_CONFIG_ERROR | Config validation failed (every offending field path and reason printed) |
| 3 | EXIT_PORT_IN_USE | DNS listen port already bound |

Failure philosophy: missing filter rule files are skipped with a warning; a plugin that fails to start never takes the server down; an unwritable query-log directory degrades to in-memory mode automatically; runtime upstream outages are absorbed by circuit-breaker health checks with single-node failover — fail-safe degradation without deadlocks, and startup is never blocked.

---

## Configuration

Full example in `config/config.example.yaml` (layered model: any field you omit falls back to built-in defaults).

```yaml
server:              # DNS listeners
  bindAddress: 0.0.0.0
  ipv6Enabled: false # IPv6 listening switch (default false; true binds the wildcard as [::] dual-stack, see config.example.yaml)
  recursionEnabled: true # Global recursion switch (when off, external queries return REFUSED)
  allowRecursion: []  # Level-2 recursion ACL: CIDRs allowed to recurse (empty = deny all)
  udpPort: 53        # 0 not allowed; tcpPort: 0 disables TCP
  tcpPort: 53
  hostname: ""        # Public service name (optional, e.g. dns.example.com): startup validates
                      # that cert SAN/CN covers it, fails fast listing the cert's actual domains;
                      # banner prints DoH/DoT/DoQ client connection hints
  tls:               # Secure-transport certs (shared by DoT/DoH/DoQ; required if any is enabled)
    certFile: TLS/fullchain.pem   # PEM full chain
    keyFile: TLS/privkey.pem      # PEM private key (PKCS#8 or PKCS#1; DoQ supports RSA only)
    minVersion: TLSv1.3           # DoT/DoH minimum TLS: TLSv1.3 (default) / TLSv1.2 (legacy transition)
                                  # modern ECDHE/AEAD suites only; DoT never negotiates ALPN;
                                  # DoQ is pinned to TLS 1.3; the deprecated TLSv1/TLSv1.1
                                  # are rejected on every protocol

  dot:               # DNS over TLS (RFC 7858), disabled by default
    enabled: false
    port: 853
  doh:               # DNS over HTTPS (RFC 8484; HTTP/2 h2 and HTTP/1.1 both supported), disabled by default
    enabled: false
    port: 443
    path: /dns-query
  doq:               # DNS over QUIC (RFC 9250, ALPN doq), disabled by default; can coexist with DoT on one port
    enabled: false
    port: 853
yianlink:            # YiAN-Link private encrypted transport (moves DNS payloads only; no parsing/cache/filtering)
  enabled: false
  port: 6833          # must not collide with plain TCP / DoT / DoH ports
  psk: ""             # 256-bit Base64 pre-shared key (32 bytes after decoding); required when enabled
                     # Admin UI token-style: GET /api/config returns masked preview (first4+****+last6), never plaintext;
                     # "Reset PSK" generates a new key, shown once in a dialog, confirmed before write;
                     # unchanged saves submit placeholder ****** preserved server-side; reset logs PSK_RESET
                     # audit (details carry no plaintext, reusing P1-8/H5 masking)
upstreams:           # Upstream DNS (at least one; node weights are computed automatically by Trend Prediction)
  - address: https://doh.pub/dns-query   # host / host:port / full URL (DoH may carry a path)
    protocol: DOH            # UDP / TCP / DOT / DOH / YIANLINK (default ports 53/53/853/443/6833)
  - address: tls://dot.pub  # DoT may use tls://dot.pub (same as dot.pub:853)
    protocol: DOT            # the address scheme must match protocol, otherwise the entry is skipped with a warning
  - address: yianlink://192.0.2.5:6833   # YiAN-Link private encrypted upstream (AES-256-GCM framed protocol, default port 6833)
    protocol: YIANLINK       # per-entry pre-shared key via psk (must equal the peer gateway's yianlink.psk); validation fails when missing
    psk: ""                  # 256-bit Base64 (32 bytes after decoding); admin UI token-style, same as yianlink.psk
upstream:            # Upstream query strategy (Settings → DNS Service → Upstream strategy; hot-reloadable)
  strategy: ROUND_ROBIN      # ROUND_ROBIN load balancing / TREND_PREDICTION trend prediction / PARALLEL parallel requests
  resetStateOnUpdate: false  # reset circuit-breaker and RTT state when saving config (false = keep as much as possible)
domainRouting:       # Split DNS: matched domains bypass smart scheduling and go straight to the given upstream (hot-reloadable)
  - domainPattern: www.a.com        # exact domain
    upstreamAddress: 223.5.5.5:53   # [udp|tcp|dot|doh://]host[:port], default udp:53
    timeoutMs: 2000                 # dedicated upstream timeout (0 = default 2000ms); SERVFAIL on timeout
  - domainPattern: "*.b.com"        # wildcard: matches any sub-domain of b.com (not b.com itself)
    upstreamAddress: udp://119.29.29.29:5353
    timeoutMs: 0
  # Loop protection: upstreamAddress must not point back to this gateway's own DNS listener (rejected on save)
filter:              # AdGuard-style rules (missing files are skipped with a warning)
  blocklists: [data/filters/ad-hosts.txt]   # Global blocklist (||domain^, hosts IP lines, etc.)
  allowlists: [data/filters/allow.txt]      # Global allowlist (@@ exceptions beat blocklists)
  rewrites:   [data/filters/rewrites.txt]   # Rewrites: source → target IP/IPv6/CNAME (exact 1:1 or *. wildcard cross-domain; same-domain self-reference forbidden, automatic CNAME loop detection)
  clients:                          # Per-client IP/CIDR rule sets
    - client: 192.168.2.0/24
      blocklists: [data/filters/kid-block.txt]
cache:
  enabled: true
  maxEntries: 100000                # cache capacity (default engine: frequency-aware; caffeine fallback)
  defaultTtlSeconds: 300
  negativeTtlSeconds: 60            # NXDOMAIN negative cache
  minTtlSeconds: 0                  # minimum cache TTL (0 = unlimited; frequency-aware needs min=0 or >=30 to float)
  maxTtlSeconds: 0                  # maximum cache TTL (0 = unlimited; frequency-aware needs max=0 or <=86400)
storage:                            # data root (query logs / SQLite db; relative paths resolve against the jar directory)
  dataDir: data
  statisticsRetention: 30d          # statistics retention: 1h/6h/12h/1d/7d/30d/90d/180d or custom (e.g. 36h)
  queryLogRetention: 7d             # resolution logs (SQLite query_logs table) retention; defaults to / at least 180d when Level-2 compliance is enabled
  auditLogRetention: 90d            # operation logs retention; defaults to / at least 180d when Level-2 compliance is enabled
logging:                            # v1.1.0-Beta3: queryLogPath / retentionHours / storageType were
                                    # removed with the JSONL channel; leftover values are ignored silently
  queryLogEnabled: true
  statsRetentionHours: 24           # statistics window (hours)
  maxEntries: 100000                # in-memory ring buffer capacity
  auditSyslogHost: ""               # optional Level-2 audit syslog target (empty = disabled)
  auditSyslogPort: 514              # syslog UDP port (default 514)
web:                                # Web admin plane (isolated from the DNS data plane; never on the query path)
  enabled: true
  bindAddress: 127.0.0.1
  port: 8080
  adminUsername: admin
  adminPassword: admin              # ⚠️ change this in production
plugins:                            # Plugin-private config (read via DnsConfigProvider.subset("plugins.<name>"))
  rate-limiter:
    qps: 5000
```

> **Config persistence**: settings saved from the Web admin are validated as a whole first; on success they are atomically written back to the config file used at startup (YAML/JSON by extension), then applied to the runtime config. If the write fails, the entire save is rejected — "settings lost after restart" cannot happen. With multiple config files merged at startup, the first source file is written back.

> **Level-2 audit retention (P0-4)**: when `compliance.level2Enabled=true`, `storage.auditLogRetention` defaults to **180d** if not explicitly configured; explicit values below 180d are rejected on load/save (backend validation is independent of the frontend). Values of 180d, 360d or any custom value ≥180d are accepted. Disabling compliance restores the historical 90d default and validation behavior; records already retained under 180d are not deleted immediately and are only cleaned by the next retention pass using the then-effective threshold. Audit and query-log (`storage.queryLogRetention`) retention remain independent.
>
> **Level-2 audit anti-tamper (P0-5)**: when `compliance.level2Enabled=true`, `clear-query-log` no longer clears `audit_logs`; clearing requires the dedicated high-risk endpoint `POST /api/v1/logs/audit/clear` with `confirm=true`, a distinct `approver`, and optional `approvalTime/reason`. The clear event itself is written first and retained. `audit_logs` gains idempotently migrated `prev_hash` and `hash` columns (SHA-256 chain, GENESIS start, legacy rows stay NULL). An append-only trail file `<dataDir>/audit_trail.log` is written in parallel; file/syslog failures only WARN and never affect SQLite or DNS. Verification is available at `GET /api/v1/logs/audit/verify` and runs once at startup; breaks log `[ERROR]` and are written to the trail. Disabling compliance restores the legacy clear behavior with no chain and no trail file.
>
> **Level-2 recursion ACL (P0-6)**: when `compliance.level2Enabled=true` and `server.recursionEnabled=true`, recursion is allowed only when the source IP matches a CIDR in `server.allowRecursion`; no match, an empty list, or an invalid CIDR is denied (empty list logs a startup WARN, invalid CIDR fails startup). `server.recursionEnabled=false` wins over the ACL: external queries return REFUSED without any CIDR match. The ACL uses DNS `clientAddress()` only (no `X-Forwarded-For`); reverse-proxy deployments must preserve the real source address or extend this policy. Recommended networks: `192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`, `127.0.0.0/8` plus the actual client IPv6 prefix. Disabling compliance returns to the global `recursionEnabled`-only behavior with no ACL.
>
> **Level-2 query-log retention (P0-7)**: when `compliance.level2Enabled=true`, `storage.queryLogRetention` defaults to **180d** if not explicitly configured; explicit values below 180d are rejected on load/save (path `storage.queryLogRetention`, with the message “Level-2 requires DNS access-log retention of at least 180 days”). 180d, 360d, or any custom value ≥180d is accepted. Disabling compliance restores the historical 7d default when not explicit; records retained under 180d are not deleted immediately and are only cleaned by the next retention pass using the then-effective threshold. Query-log and audit-log retention policies remain independent.
>
> **Level-2 component fail-closed (P1-H1)**: when `compliance.level2Enabled=true`, the web admin checks three critical components before startup — `sqlitePersistence` (SQLite persistence), `auditLog` (audit service) and `userService` (multi-user system). If any of them is missing, **web-admin startup is refused** and a `[FATAL]` line names the missing components and the remediation direction (never echoing data-dir paths, passwords or connection strings); **the DNS query service keeps running unaffected**, and restarting after the components are restored (usually fixing the `storage.dataDir` path / free disk space / file permissions) brings the admin plane back. The check runs before any listening socket is bound, so no socket leaks; if the compliance switch is turned on at runtime, the login entry fails closed the same way (no multi-user credential verifier means every login is rejected — the legacy single-account fallback is never used). **With compliance disabled, historical degradation is fully preserved**: a failing SQLite open only logs a `[WARN]` and degrades to in-memory mode, the admin plane starts normally and legacy single-account login stays available. Deployment requirement: before enabling compliance, ensure the SQLite data directory is writable, disk space is sufficient, and table structures such as `sys_users` are intact.
>
> **Level-2 password-expiry revalidation (P1-2 / H6)**: when `compliance.level2Enabled=true` the **90-day** password age (`PasswordPolicy.MAX_AGE_MS`) is enforced against existing credentials on every request: (1) **Session** — normal-state sessions (`passwordChangeRequired=false`) are re-checked in `AuthService.validate`; an expired session is removed and rejected with 401 (the change-required session is exempt from this layer and confined to the change-password allowlist by the existing `enforcePasswordChange` 409 gate, preventing an expiry/change-password deadlock). Historical sessions created while compliance was off (snapshot 0, cannot be re-evaluated retroactively) are also rejected after the switch is enabled — **a fresh login re-enters full policy evaluation** (H6 issue 3). (2) **Token** — `UserService.verify(rawToken)` checks the owner's `last_password_change`; an expired password fails token authentication (HTTP 401, same semantics as an invalid token), the existing `revokeAllTokens` hook revokes tokens on password change, and permanent tokens (`expiresAt=0`) cannot outlive the password validity window. (3) **`last_password_change=0` (pre-migration unknown)** — seeded with the current time at the instant of the first successful login (`WHERE last_password_change=0`, idempotent, once per user, one grace period), after which the 90-day clock runs normally; **with compliance disabled nothing is written and 0 stays 0 — historical behavior is byte-for-byte unchanged**. After a successful password change the session snapshot is refreshed to `now+90d` and the session returns to normal.
>
> **Level-2 security-event audit & change-password rate limiting (P1-3 / H7)**: when `compliance.level2Enabled=true` the following security events are written to the audit hash chain (`SecurityAuditFilter` → `AuditLogService`, append-only, never bypassing the existing chain): (1) **`PASSWORD_CHANGE_FAILED`** — a wrong old password / password-policy rejection on change-password (400), which also enters `(username, ip)` rate limiting: **the same shared `complianceLimiter` as login** (5 failures / 300s, one unified authentication-failure budget that prevents “blocked on login → continue guessing via change-password” bypass); the 6th attempt returns 429 `TOO_MANY_ATTEMPTS` (a bucket-level 5-minute cooldown only — **no account lockout, no session revocation**, so an attacker cannot lock out the victim through the change-password endpoint), and a successful change clears the counter. The 429 itself is recorded as `BRUTE_FORCE_BLOCKED` (detail tagged password-change), and failures also feed the existing `BRUTE_FORCE_DETECTED` sliding window. (2) **`HTTPS_REQUIRED_REJECTED`** — `HTTPS_REQUIRED` 400 and `LISTENER_NOT_SECURE` 403 (rejected inside `applySecurity` before dispatch, bypassing the post-handler 403 hook, hence logged in place). (3) **`POLICY_REJECTED`** — user-management policy rejections (create/update/reset/delete validation 400s, detail carries `INVALID_USER`/`INVALID_PASSWORD`) and invalid high-risk audit-clear parameters (`CONFIRM_REQUIRED`/`APPROVER_*`/`INVALID_APPROVAL`; that entry point has an `isComplianceEnabled` precondition so it is inherently compliance-on-only). RBAC 403s remain covered by the existing `afterHandler`→`FORBIDDEN_ACCESS` and are not double-logged; syntax errors such as `BAD_JSON` are not security events. **With compliance disabled no audit or rate limiting is added**: N consecutive change-password failures keep returning the historical 400 and audit_logs gains no new action.
>
> **Level-2 real client IP resolution (P1-4 / H5)**: when `compliance.level2Enabled=true`, the admin-plane audit `client_ip`, login/change-password rate limiting (both the IP dimension and the `(username, ip)` account dimension) and the DDNS source IP all switch to the **real client IP resolved from X-Forwarded-For** — the XFF header is honored only when the TCP remote is a **trusted proxy** (loopback or matching a `web.tls.trustedProxies` CIDR, **reusing the existing B2 configuration, zero new config**), using **hop-by-hop stripping**: walk right-to-left, skip trusted proxies, and take the first untrusted address (a forged leading segment is never accepted; a garbage segment stops the walk and falls back to the last confirmed candidate — better to be wrong than to trust garbage). **XFF from untrusted sources is ignored entirely** (a direct attacker forging XFF cannot pollute audit/rate-limiting/lockout). This fixes two distortions: (1) after compliance forces loopback binding, audit `client_ip` was always `127.0.0.1`, failing the “who operated from where” forensics requirement; (2) `LoginRateLimiter` fully exempts loopback in the IP dimension, so IP rate limiting was entirely disabled and account buckets all collapsed onto one key (an approximate global lockout). **DDNS `resolveIp`**: under compliance it is unified with the admin plane (trust only verified proxies; direct connections without XFF naturally fall back to the remote address); **with compliance disabled the historical behavior is kept byte-for-byte** (unconditional first XFF segment); DDNS deployments behind a reverse proxy must add the proxy source to `web.tls.trustedProxies`, otherwise automatic IP detection falls back to the remote address. With compliance disabled no path parses XFF and client_ip equals the remote address (historical contract). XFF resolution runs once per admin request only (pure string operations plus IP-literal validation, zero DNS, zero IO) and never enters the DNS query path.
>
> **Level-2 dedicated audit-read permission (P1-5 / H8)**: when `compliance.level2Enabled=true` an eighth resource plane **`AUDIT` (key=`audit`)** is introduced and the three audit-read endpoints converge onto it — `GET /api/v1/logs/audit` (paging, new exact route taking precedence over the `{type}` template), `GET /api/v1/logs/audit/verify` (hash-chain verification) and `GET /api/v1/logs/audit/reconcile` (DB↔file reconciliation; the latter two migrated from the `MAINTENANCE` plane). Role matrix (`PermissionPolicy` special case, `level2=true`): **SUPER_ADMIN default/cap=READ** (a new super admin needs no extra step; the audit plane has no WRITE semantics — high-risk clearing still goes through the SUPER_ADMIN-only route plus B3 two-person approval); **ADMIN default=NONE, cap=READ** (a super admin explicitly grants via the existing `PUT /api/v1/admin/users/{id}/permissions {"audit":"READ"}` — same `saveOverrides` cap validation, `PERMISSION_UPDATE` audit and cache invalidation, with the “审计日志/Audit logs” row available in the permission dialog); **VIEWER default=NONE and cap=NONE (fully loses audit read and cannot be granted it — grant requests return 400 INVALID_PERMISSION)**. Unauthorized access returns the existing 403 `FORBIDDEN` (the message names the “audit logs” plane without leaking audit data) and is recorded as `FORBIDDEN_ACCESS` — this round also fixes a pre-existing gap: interceptor-level RBAC 403s (insufficient resource plane/role) previously returned early and bypassed the `afterHandler` hook, leaving privilege-escalation probing unaudited; they are now logged in place (unified with business-layer 403s, completing the P0 `FORBIDDEN_ACCESS` semantics; **this interceptor-level logging is `level2Enabled`-gated per the global P1 constraint — silent with compliance disabled, restoring the historical “interceptor 403 leaves no trace” behavior, while the P0 `afterHandler` logging of in-handler business 403s stays ungated and byte-for-byte unchanged**; rate limiting stays on the H7 authentication-plane scope — probing is covered by the audit alert chain). **Not converged**: `POST /api/v1/logs/audit/clear` (write), `GET /api/v1/logs` (dashboard intentionally excludes audit), `/api/v1/logs/settings`, `type=error/runtime/slow/ai_dga` (business logs); **all audit write instrumentation is untouched**. **With compliance disabled the `AUDIT` plane falls back to the common-plane rules** (VIEWER default/cap=READ — historically readable and grantable), fully preserving legacy behavior. No new configuration item, no parallel allowlist (reuses the `Resource`/`PermissionService`/`sys_user_permissions` chain end to end).
>
> **Level-2 built-in admin lifecycle (P1-6 / P1-1)**: when `compliance.level2Enabled=true` the built-in `admin` (the account behind the config-authoritative `web.adminUsername`) supports **disable and rename**, both through the existing endpoint `PUT /api/v1/admin/users/{id}` (SUPER_ADMIN-only; ADMIN/VIEWER get 403 with audit) — **disable** = `{"status":"DISABLED"}`: lockout-proof fail-closed (the system must contain **another ACTIVE SUPER_ADMIN**; DISABLED super admins do not count — first create one via `POST /api/v1/admin/users {"role":"SUPER_ADMIN"}`), after which login is rejected (the config-credential branch checks `active` only after credential verification, keeping a unified 401 to prevent enumeration), **existing sessions are invalidated immediately** (`invalidateOtherSessions` removes all) and **API Tokens are rejected by the active re-check** (existing `verify(rawToken)` mechanism, zero new code); re-enable = `{"status":"ACTIVE"}` on the same endpoint. **Rename** = `{"username":"new"}`: keeps the user id and all associations (permissions/tokens follow by userId; historical `audit_logs.username` rows are text snapshots and are never rewritten — the rename event's details establish the attribution chain), written config-authority-first then DB (a DB failure rolls the config back to a consistent state; the new name must be 2-32 chars of letters/digits/`_ . -`, duplicates return 400). Both operations are audited as `USER_UPDATE` (details carry `builtinAdmin=true` / `renamed=old->new` / `invalidatedSessions=N`), with decision+write under a singleton lock against concurrent bypass. **Rename does not require another super admin** (the same account only changes name — the super-admin count is unchanged; requiring it would block the very first migration step "rename the sole super admin"). **With compliance disabled, historical behavior is fully preserved**: disabling writes the DB row but login is not intercepted (the legacy quirk that config-authoritative credentials never checked `active` is kept byte-for-byte); rename requests are explicitly rejected with 400 (the capability does not exist historically — never silently ignored). No new configuration item, no schema change (reuses the existing `sys_users.status/username` columns).
>
> **Level-2 session idle sliding expiry (P1-7 / P1-3)**: when `compliance.level2Enabled=true`, admin login sessions keep the existing **absolute 8-hour cap unchanged** (fixed in the `AuthService` constructor, not a config key) and add a **15-minute idle sliding timeout** (single source of truth: `DEFAULT_IDLE_TIMEOUT_MS=15*60_000`, programmatic injection via `setIdleTimeoutMillis` — clamped with `Math.max(0,·)`: no new YAML key is added because the configuration model currently provides no existing session-timeout structure to reuse, and a new key would ripple through 10+ `DnsConfig` construction sites, conflicting with the minimal-change / no-second-config red lines — deferred to the next config-model milestone): every successful `validate` refreshes the last-access instant (pure in-memory `ConcurrentHashMap` write, zero DB, no throttling — memory writes have no amplification and throttling would distort the activity timestamp); the idle check uses **strictly-greater** semantics (exactly 15 minutes still gets one grace); **refreshing moves only the activity timestamp, never the absolute `expiresAt`** — equivalent to `min(now+idle, absoluteExpiry)`, so a continuously active session still dies at 8 hours; **clock-rewind is fail-closed** — a wall clock falling back before the last-access instant (NTP correction / manual adjustment) is treated as idle-expired and removed, `validate` and `purgeExpired` sharing the same rule; every time decision goes through the injectable `setClock(LongSupplier)` (default `System::currentTimeMillis`, byte-identical behavior; tests construct idle/rewind scenarios with zero sleep). On expiry the response stays the unified 401 “unauthorized or token expired” (no distinction between idle timeout and invalid credentials — prevents session-state enumeration), audited via the existing `HttpRouter` `LOGIN_FAILED` instrumentation (zero new hooks, H7 scope). **API Tokens are unaffected by the idle dimension**: each token hit re-verifies via `verify(rawToken)` and creates a fresh snapshot session (no idle state carrier); its lifecycle is closed by absolute `expires_at`, account `active` (including P1-6 disable / password-change revocation) and the 90-day password expiry (H6) — device channels (low-frequency DDNS reporting) are never cut off by a 15-minute idle window. **Orthogonal to P1-6**: disable/rename proactively wipes sessions at the moment of the operation and counts them in `invalidatedSessions=N`; idle expiry is passive per-request cleanup — the two sets are disjoint and counts never mix. **With compliance disabled (or `idleTimeoutMs=0`) behavior reverts fully to historical**: absolute 8h only, no idle check, no activity refresh, rewinds keep passing as before — byte-for-byte; the check lives only in the admin-plane `validate`/`purge` and never enters the DNS query path.
>
> **Level-2 write-operation audit completion (P1-8 / P1-4)**: when `compliance.level2Enabled=true`, the **write paths** of rules and the AI engine gain auditing (via the existing `AuditLogService.record` async hash-chain offer — non-blocking, no sync flush, no new tables or parallel event system), named in the existing `*_UPDATE`/`*_REJECTED` two-part style:
> (1) **All eight write endpoints of `RuleController`**: `POST/PUT /api/rules` (append/replace) plus quick allow/block (`POST /api/v1/rules/whitelist|blocklist`) log **`RULE_UPDATE`** (target=group; details carry `Mode: append|replace|quick-allow|quick-block`, line/byte summary, Added and per-group counts — **full rule text never enters the audit**; for quick ops the domain itself is recorded as the resource identifier); validation rejections, `accepted=false` (illegal/duplicate domain) and 404 paths log **`RULE_REJECTED`** with the reason.
> (2) **The four remote-source endpoints** (`POST/PUT/DELETE /api/rules/sources`, `POST …/refresh`) log **`RULE_SOURCE_UPDATE`** (`Action: add|save|remove|refresh`) / `RULE_SOURCE_REJECTED`: targets identified by `id/name`, and **source URLs always have query/fragment stripped** (subscription URLs commonly carry token/key parameters — aligned with the H2 PSK masking precedent); **delete looks the source up in `sources()` beforehand and records `before{name,url}` as the pre-value**; refresh records its scope and trigger count.
> (3) **AI engine writes**: only `POST /api/v1/ai/engine/check` (triggers async version/allowlist alignment) is a write endpoint outside the config domain; it logs **`AI_ENGINE_CHECK` / `AI_ENGINE_CHECK_REJECTED`** — instrumentation only, inference/alignment logic untouched; exception messages are truncated into the audit (the API Key only ever lives in request headers and never enters events). **AI policy/switch configuration writes (filter.ai* etc.) go through `PUT /api/config`, where the existing three-state `CONFIG_UPDATE`/`CONFIG_REJECTED` chain plus H2 sanitization already covers them — zero changes and no duplicate instrumentation this round.**
> (4) **Scope alignment**: the operator comes from `HttpRouter.operatorOf` (session reverse lookup) and the client IP reuses the **H5 `clientIp` hop-by-hop-stripping** instance method (XFF from untrusted sources equally ignored); timestamps and the hash chain are provided by the existing `AuditLogService`. **403 permission rejections are left to the H8 interceptor's in-place `FORBIDDEN_ACCESS` — the handler never runs, so business-layer double-logging is structurally impossible** (locked by a test). **H7 rate limiting is not reused** (it only covers authentication surfaces; business writes are gated by the RBAC resource-plane WRITE cap, and a bulk import = one event per request — inherently the aggregation granularity). **With compliance disabled all new events stay silent** (legacy constructors inject `()->false`, so directly-built tests and degraded assemblies see zero behavior change), while existing events (LOGIN_FAILED/CONFIG_UPDATE/USER_UPDATE/FORBIDDEN_ACCESS, etc.) remain byte-for-byte unchanged.
>
> **Level-2 audit CSV export & monthly report (P1-9 / P1-5)**: when `compliance.level2Enabled=true` two new **read-only export endpoints** are added, both on the H8 `AUDIT` resource plane (SUPER allowed by default / ADMIN requires explicit READ grant / VIEWER cap=NONE → 403 with interceptor `FORBIDDEN_ACCESS` logging — structurally no bypass): (1) **`GET /api/v1/logs/audit/export`** (streaming CSV) — `from/to` (epoch millis, default last 7 days); a **window > 31 days is rejected with 400 rather than truncated** (truncated forensic material is misleading); `maxRows` (1..50000, default 50000) stops writing at the cap with a one-row lookback for a **precise truncated flag**; the response is a chunked `Content-Disposition: attachment` stream (batches of 500 = LogQuery cap, memory O(batch) independent of total), **UTF-8 BOM** (Excel CJK), header of 9 columns `timestamp,datetime,username,client_ip,action,target,details,prev_hash,hash` (hash-chain columns let the export be **re-verified offline**); escaping = RFC4180 (fields containing `, " CR LF` quoted with doubled quotes) + **formula-injection guard** (leading `= + - @ TAB CR` prefixed with `'`, OWASP practice); details are emitted as stored **without a second sanitization pass** — the write side already sanitizes per H2/P1-8, export only applies format-level protection. (2) **`GET /api/v1/logs/audit/report?month=YYYY-MM`** (monthly audit report, JSON, default current month) — `{month, from, to, total, byAction, topUsers[10], topClientIps[10], chainVerify}`; aggregation is **range SQL GROUP BY over `audit_logs`** (`AuditLogDao.aggregateByAction/topBy`, column whitelist `username/client_ip` against injection; a single scan of a ≤31-day window — a low-frequency assessment operation, no materialized bucket added, never touching the query-log hot ranking path), `chainVerify` reuses the existing four-field `verifyChain()` shape. (3) **Exports audit themselves**: both operations log **`AUDIT_LOG_EXPORT`** (same family as `AUDIT_LOG_CLEAR`; details carry `Mode: csv-export|monthly-report` plus range/rows/truncated or month/total/chainIntact; recorded in `finally` so a mid-stream disconnect still leaves a trace), operator from the session, IP via the **H5 hop-by-hop resolution**; H7 rate limiting is not reused (auth surfaces only, per P1-8). **With compliance disabled: export/report return 400 `COMPLIANCE_DISABLED` (explicit rejection, P1-6 practice), while the existing `/api/v1/logs/audit` paging and verify/reconcile/clear behavior stay byte-for-byte unchanged**. No new config item, no schema change, zero third-party CSV libraries (pure JDK StringBuilder/Writer).
>
> **Encrypted DNS baseline (P1-10 / P1-6)**: `config/config.example.yaml` now enables **DoT (853) and DoH (443, `/dns-query`) by default** (the Level-2 classified-protection transport-encryption baseline; DoQ stays out of the default baseline due to its heavier client ecosystem and dependencies — enable on demand). Two hard boundaries: **(1) it is a static template baseline — runtime defaults are unchanged**: the configuration model `defaults()` for dot/doh/doq remain disabled, so existing user config files without `server.dot/doh` fields behave **byte-for-byte identically** after upgrade (no 853/443 binding, no certificate requirement, zero startup-chain changes); DoT/DoH only start when the example is explicitly copied or `enabled: true` is explicitly set. Enabling has always been driven by user configuration and is independent of `compliance.level2Enabled` (no runtime gating — adding one would break existing explicitly-enabled deployments). **(2) Certificates are a hard startup precondition (fail-closed)** — with any secure protocol enabled, `server.tls.certFile/keyFile` must be a valid PEM cert/key pair: a missing/unreadable file, a pairing failure, or (when `server.hostname` is set) a leaf certificate whose SAN/CN does not cover the hostname all cause **startup failure** (startup-level exception + existing exit codes, reverse-order rollback) and **never silently degrade to plaintext**; port conflicts follow the existing `PortInUseException` semantics (same as UDP/TCP/Web). Certificate issuance (self-signed / Let's Encrypt): **Wiki 5.3**; client setup examples: **Wiki 5.5**; if 443 conflicts with a same-host reverse proxy or site, change `server.doh.port` or disable DoH and keep DoT (either alone satisfies the baseline). Plaintext UDP/TCP 53 **coexists** with the encrypted channels — restricted to intranet/limited scenarios or legacy-client transition; steer external clients to DoT/DoH. **Upstream egress** should likewise prefer DOT/DOH entries (the example `upstreams` already demonstrates 1.1.1.1 over DoT), keeping plaintext UDP upstreams only for intranet forwarding or as fallback when encrypted upstreams are unreachable.
>
> **Admin-plane exposure minimization baseline (P1-11 / P1-7)**: the web admin plane is **loopback-only by default (`127.0.0.1`)** — the same default at all three layers: the configuration model `WebConfig.defaults()`, the absent-field fallback (missing/blank → `127.0.0.1`) and `config.example.yaml` (this default has never changed since the very first commit; this round hardens comments/docs and locks the behavior with tests — **zero runtime product-code changes**). With `compliance.level2Enabled=true` an existing hard constraint applies: a non-loopback bind is **forcibly rewritten to `127.0.0.1` with a WARN** (loopback-only admin listening is a compliance requirement; remote access must go through a front reverse proxy). **With compliance disabled an explicit configuration always wins and is never overridden** — `0.0.0.0` / intranet / public IPs can all be bound with no startup warning (per the 2026-12-06 decision "public access allowed"; exposing the admin plane is a permitted deployment form, residual risk knowingly accepted, with exposure mitigated by the three defense lines below). **Preconditions for explicitly exposing to the public**: (1) `web.tls` certificates or a front proxy terminating TLS (`web.tls.terminatedByProxy=true`); (2) login rate limiting (5/60s, plus the `(username,ip)` dimension under compliance) and the full audit chain in place; (3) the anti-crawler double insurance in place (`robots.txt Disallow: /` + `X-Robots-Tag: noindex,nofollow,noarchive` and the two other security headers). **Recommended remote-administration pattern — front reverse proxy**: Nginx/Caddy terminates HTTPS → upstream points at `127.0.0.1:8080` → gateway sets `web.tls.terminatedByProxy: true` (the B2/H1 proxy mode, with X-Forwarded-Proto enforcement and H5 trusted-proxy XFF hop-by-hop resolution; add `web.tls.trustedProxies` CIDRs for cross-host proxies). Bind-failure semantics are address-independent: port occupied → `PortInUseException` (protocol + port) → reverse-order rollback + existing exit codes, identical to UDP/TCP/DoT/DoH.
>
> **Intranet/Internet isolation baseline (P1-12 / P1-8)**: a deployment-side compliance baseline document (a documentation-class engineering baseline — itself not switched by `compliance.level2Enabled`; every runtime behavior mentioned below carries an explicit switch boundary, summarized at the end). **(1) Dual-instance deployment (primary form, process-level isolation)**: the intranet instance and the internet-facing instance are **two fully independent processes** — each with its own `config.yaml` and its own `storage.dataDir` (a single data root: SQLite audit/statistics, query logs and the `zones` view directory are all isolated under this root), sharing no ports or files. **Intranet instance**: `web.bindAddress: 127.0.0.1` (or an intranet management IP), clients are intranet subnets, `upstreams` point at intranet DNS (plaintext UDP is intranet-only; prefer DOT/DOH for anything external), local Zones host internal authoritative domains. **Internet-facing instance**: data-plane ports exposed on the DMZ/public address as needed, clients are external, **all `upstreams` must use DOT/DOH encrypted egress** (per the P1-10 baseline); `server.dot.enabled`/`server.doh.enabled: true` with valid certificates (a missing certificate = startup failure, fail-closed — this behavior is switch-independent); the admin plane is never exposed directly and must front through a reverse proxy (`web.tls.terminatedByProxy: true`, proxy terminates HTTPS → upstream points at `127.0.0.1:8080`; for a cross-host proxy also configure `web.tls.trustedProxies` CIDRs so H5 XFF hop-by-hop resolution yields the real client IP). **(2) Dual-view deployment (auxiliary form, logical isolation inside one instance, switch-independent)**: local Zones isolate resolution results by client subnet — under `<storage.dataDir>/zones`, `default/` is the baseline view, `v4_<dotted-address>_<prefix-len>` (e.g. `v4_192.168.1.0_24`) and `v6_<underscored-address>_<prefix-len>` (e.g. `v6_2001_db8__32`) are subnet views; the LPM prefix tree selects the **most specific** view, a same-named zone overrides `default`, and IPv4-mapped IPv6 clients are normalized to IPv4 to hit `v4_` views. Internal-only domains go exclusively into intranet subnet views while external queries are served by `default` — view-level isolation without a second process; view data is isolated by physical directories (writes follow the atomic-write red lines, never moved across directories). **(3) Isolation boundary checklist**: (a) admin plane vs data plane — the admin plane is loopback-only by default (P1-11, a historical default), the data plane listens on 53/853/443 as configured, no shared ports; (b) intranet vs internet — dual instances isolate processes and data roots, dual views isolate resolution results by client IP; (c) upstream egress vs client ingress — **the two directions are encrypted independently**: ingress = `server.dot/doh` (+ certificates), egress = `upstreams[].protocol` (DOT/DOH; plaintext UDP only for intranet forwarding or as fallback); (d) audit/logs — each instance's `audit_logs`/`query_logs`/statistics live entirely under its own `storage.dataDir` with independent retention and cleanup (the ≥180d query/audit retention floor under compliance is level2-gated behavior), assessment evidence = each instance's own `/api/v1/logs/audit` (paging / CSV export / monthly report, H8 AUDIT-plane permission convergence) + append-only file reconciliation. **(4) Interlock quick-reference with existing compliance capabilities** (details in their own sections, not restated here): H1 — with level2=true the admin plane is force-bound to loopback, TLS/reverse-proxy is a hard precondition, and missing components refuse admin startup; P1-11 — three-layer loopback default (switch-independent), forced loopback with level2=true, explicit binds honored as-is with compliance off (public exposure is a decided-and-permitted form); H8 — with level2=true audit reads are limited to SUPER_ADMIN and explicitly granted ADMIN; P1-10 — the example enables DoT/DoH by default (config-driven, switch-independent), missing certificate fails closed; H5/B2 — with level2=true, trusted-proxy judgment + XFF hop-by-hop stripping + XFP plaintext rejection. **(5) Switch-boundary summary** — **effective only with `level2Enabled=true`**: forced loopback and the TLS/reverse-proxy precondition, AUDIT read-plane convergence, login/change-password rate limiting and security-event audit, 90-day password revalidation, XFF real client IP, audit CSV export/monthly report, the 180d retention floor, the recursion ACL (`server.allowRecursion`); **switch-independent (architecture choices / historical defaults, effective in both states)**: dual-instance deployment itself, dual-view resolution isolation, `storage.dataDir` root isolation, the loopback admin default, explicit `web.bindAddress` honored as-is (compliance off), ingress/egress encrypted transports being config-driven, and certificate fail-closed.
>
> **Operations alerting (P1-13 / P1-9)**: effective **only when `compliance.level2Enabled=true`** — the gateway embeds `OperationsAlertService` (background virtual thread `ops-alert-engine`, default 60s cycle) probing three anomaly classes off the hot path; every data source is an existing lock-free read surface (`PerformanceMetrics.snapshot()` sliding windows, `dns.upstream.queries/failures{server}` counter deltas, `ZoneSnapshot` immutable snapshots + zone-file mtimes) — **zero new counters/locks/IO in the query pipeline**. With compliance disabled nothing is evaluated, baselined, reported or recorded (first-line short-circuit each cycle, hot-switch safe, byte-for-byte legacy behavior). Trigger conditions (thresholds are code-constant single source, injectable for assembly/tests, zero new YAML keys): (1) **resolution anomaly** — the three-kind window failure rate (upstream timeout+SERVFAIL / REFUSED / NXDOMAIN) ≥ 20% with ≥ 100 window queries; (2) **upstream failure (per node)** — baseline-differenced per-node counters, delta fail-rate ≥ 50% with ≥ 50 delta queries, first round only records the baseline (restart-safe; negative deltas from clear-stats re-baseline automatically); (3) **SOA expiry** — the `expire` field parsed from each zone's SOA rdata measured against the file's last-modified time: `mtime+expire` already passed → `soa-expired`, remaining ≤ 7 days → `soa-expiring` (missing/illegal SOA silently skipped, never false-alarmed). Dual recording: audit event **`OPERATIONS_ALERT`** (operator=`alert-engine`, client_ip=`local` — an internal-system marker that never masquerades as an H5 real client IP or a login account; details carry `Type:` to distinguish the three categories, same family as the P1-8/P1-9 Mode precedents) plus counter `dns.alert.triggered{type}` (aligned with the existing Prometheus-side philosophy). Alert history rides the existing `/api/v1/logs/audit` paging and P1-9 export under the H8 AUDIT plane — **no new endpoint, no new permission plane, no admin UI**; acknowledgment/silence is realized via per-key (type+target) **30-minute cooldown dedup** (persistent degradation re-alerts once per 30min; H7's authentication-plane rate limiter is deliberately not reused — mixed semantics forbidden; clock rewind conservatively skips). Recording goes through the existing non-blocking VIP audit queue (counter-only degradation and never a throw when the audit channel is absent).
>
> **Supply-chain security (P1-14 / P1-10)**: this section is a **CI/build-class engineering baseline, independent of `compliance.level2Enabled`** (not runtime-switch managed; this round changes **zero product code** — the fat jar is byte-identical before/after the profile was added: 14,238 entries / 66,292,540 B total, and an unpack grep for `dependency-check`/`cyclonedx` inside the jar returns 0, so the disabled-state regression is measured, not asserted). (1) **Dependency CVE scan**: the parent POM `security-scan` profile (**never active by default** — `mvn clean test`/`package`/release builds never touch it) pins `org.owasp:dependency-check-maven:12.1.0` (Central-verified 200) with `failBuildOnCVSS=7` — **any CVSS ≥ 7 finding fails the CI scan job** (PR red mark; triggers: push/PR to main, weekly Monday 18:00 UTC cron, manual), HTML+JSON reports. NVD updates online; `NVD_API_KEY` is injected **only via GitHub Secrets** (no key → degraded throttled run, never a credential literal in the repo). (2) **Suppressions**: root `dependency-check-suppressions.xml` — **zero entries by default = full-blocking baseline**; every new suppression must record the CVE id, rationale and re-review date, be scoped precisely (ecosystem+name+version) and approved by the owner (example kept commented out). (3) **SBOM**: `org.cyclonedx:cyclonedx-maven-plugin:2.8.2` (Central-verified; the goal's real name is `makeAggregateBom`) produces aggregate JSON+XML CycloneDX 1.5 (measured: 40 components = 13 internal modules + 27 third-party runtime entries; test-scope deps such as JUnit excluded; no plugin self-leakage) matching the fat-jar runtime inventory. (4) **Retention/release**: the workflow uploads both reports and the SBOM as **CI artifacts with retention-days: 30**; release rounds attach them to the existing release ledger (unchanged dual-verification process). Local entry point: `mvn -B -Psecurity-scan -DskipTests verify`; locally we verified plugin resolution (`help`) and real SBOM generation — the full NVD scan itself runs in CI only (NVD API quota + online DB download would hammer rate limits from dev machines — stated honestly as a scope boundary). (5) **Existing builds protected**: the top-level `<build><plugins>` contains no scan plugins, and `BuildSecurityPipelineTest` (3 cases, reusing the repo's existing snakeyaml and JDK DOM — zero new dependencies) locks: profile confinement of the two plugins, exact (non-range) pinned versions, trigger/archive/no-plaintext-credential workflow structure, and the zero-suppression default; all dependency coordinates and versions are untouched (the SBOM inventory equals the `properties` pin for pin).
>
> **UDP egress rate limiting (P1-15 / P1-11)**: the UDP data plane gains a **per-source-IP token-bucket admission layer** (`PerIpRateLimiter`, active only when `compliance.level2Enabled=true`; DoT/DoH/DoQ are TLS session planes and out of this layer's scope). (1) **Parameter calibration (single-source constants, zero config keys)**: 500 token/s steady-state per source, burst capacity 1000 — Little's law C=λ_burst·W_burst (500/s × 2s burst window); under Zipf(α≈1.1) with N=1000 sources the largest source's legitimate share is ≈13%, so at the ~4000 QPS enterprise baseline the largest legitimate source peaks at ≈500/s (exactly the legitimate heavy-source ceiling while leaving amplification attacks 200×+ of truncation headroom); deployments adjust via `setThresholds`. (2) **Orthogonality (red line)**: an independent admission unit evaluated **before** the Taylor-remainder gate, never reading or writing each other's state; SWRR/cost-energy J weights, cache TTL and the 1D-CNN are untouched (this round's diff covers only the limiter / UDP wiring / alert detector #4 / tests / docs). (3) **Rejection semantics**: exhaustion rejects new buckets; above the 65,536-bucket cap with no 5-minute-idle reclamation available it **fails closed** (memory protection first; idle duration already implies refillability — refill costs ≤2s ≪ 5min, so discarding is lossless) — reusing the existing `rejectWithServfail` fast-fail (no virtual thread, no pipeline, fixed small-packet reply that never amplifies upstream), counting `dns.query.rate_limited` and feeding P1-13's alert engine detector #4 `rate-limit-flood` (rate_limited/total delta with three thresholds: ≥100 and ≥200 and ratio ≥0.25; first round only establishes the baseline; 30min cooldown reused); the hot-path key is the `InetAddress` reference (zero string allocation; the 10M-iteration soft-bound assertion passes). (4) **Disabled state (measured)**: `tryAcquire` short-circuits on the first line — zero bucket reads/writes, zero counters; the integration test measures 3/3 NOERROR with `rate_limited`=0 and bucket count 0 while disabled, and SERVFAIL reusing the original query ID on the second packet when enabled and exhausted.
>
> **Data backup & recovery (P1-16 / P1-12)**: SQLite **online backup + offsite retention + restore drill** (`SqliteOnlineBackupService`, active only when `compliance.level2Enabled=true`). (1) **Online backup, zero blocking**: `VACUUM INTO` (sqlite-jdbc 3.45.3 embeds SQLite 3.45) runs on a **dedicated short-lived connection** — it never touches the `SqliteStorage` main connection or `ioLock`, so the audit VIP async-queue flusher contends with nothing; the source database only holds a read transaction, and under `journal_mode=WAL` readers and writers run in parallel, leaving the query path and statistics writes unblocked; everything runs on a background virtual thread (default daily; the scheduler thread stays resident but short-circuits every round when compliance is off — same pattern as P1-13, hot-enable resumes immediately). (2) **Offsite retention**: files are named `yiandns-backup-yyyyMMdd-HHmmss-SSS.db` (millisecond suffix avoids collisions; lexicographic order = chronological order) under `<dataDir>/backups/`, **keeping the newest 7** (older ones pruned in reverse-name order); an optional `setOffsiteDirectory` injects an offsite mount point (copied in the same thread after each backup) — without it only local copies exist (**offsite sync duty stays with operations**; object storage is out of this round's scope); parameters are single-source constants plus setters — **zero second backup configuration**. (3) **Restore drill**: `restoreDrill(backupFile)` restores the backup into a **temporary directory** (the production dbFile is **never touched**), validates `PRAGMA integrity_check`=ok plus core-table row counts against the live source, then deletes the temp database; real disaster recovery: stop the service → replace `yiandns.db` with the backup → start → health check. (4) **Audit & permissions**: both backup and drill write audit events `DATABASE_BACKUP`/`DATABASE_RESTORE_DRILL` (P1-8 convention: operator=system; details carry only file name/size/elapsed/row counts — never row contents); **no HTTP endpoint or UI this round** (capability entry points are service methods, all switch-gated; any future endpoint must bind existing admin-surface permissions). (5) **File protection**: POSIX 600 attempted (Windows has no POSIX ACLs — falls back to directory/volume ACLs, stated honestly); **encryption interface reserved** (`setBackupEncrypted`, per decision: default false = plaintext today; setting true fails closed and refuses to emit a backup — never silently plaintext; the implementation lands after the customer's actual requirements are decided); the `backups/` directory is naturally isolated from web static assets (classpath inside the jar) and file names have a fixed prefix with no user-controlled component. (6) **Disabled state (measured)**: `backupOnce`/`restoreDrill` short-circuit on the first line — no directory, no file, no connection, no audit trace (integration test asserts zero files/zero traces while off, and capability restored after hot-enable).
>
> **Data persistence (SQLite)**: statistics (total queries / blocks / per-protocol counters / peak QPS / cumulative failures), query logs, audit logs, error logs, runtime logs and slow logs are persisted to `<dataDir>/yiandns.db` (WAL mode; the database, all five log tables and their timestamp indexes are created automatically on first start). Counters and historical logs survive restarts. Zone configuration is unaffected and continues to use the BIND-file directory layout. Every log channel writes through a **bounded in-memory queue + a single virtual-thread batch flusher** (zero SQLite I/O on the DNS hot path; when a queue is full the entry is dropped and counted — the DNS thread is never back-pressured), and three independent retention windows — `storage.statisticsRetention / queryLogRetention / auditLogRetention` — drive hourly cleanup (DELETE plus incremental_vacuum space reclaim). The three extended log tables reuse `storage.queryLogRetention` for time-based cleanup; additionally `error_logs` is capped at 20,000 rows and `slow_logs` at 50,000 rows via an `ORDER BY timestamp DESC LIMIT 1 OFFSET N` boundary subquery followed by a single DELETE, forming a **dual anti-bloat** mechanism. Comprehensive logs are paged through `GET /api/v1/logs/{audit|error|runtime|slow}?from=&to=&keyword=&limit=&offset=`; the error-level threshold and slow-query threshold are adjustable in the “Comprehensive logs” page (`PUT /api/v1/logs/settings`), applied immediately through an `AtomicReference` and persisted to `log-settings.properties` without reloading Logback or restarting the service. If the SQLite database cannot be opened, the gateway degrades to pure in-memory behavior (query logs lost on restart) without affecting DNS service.
>
> **JSONL channel removed (v1.1.0-Beta3)**: query logs no longer write any JSONL files;
> `logging.queryLogPath`, `logging.storageType`, `logging.retentionHours` (and `retentionDays`)
> are deprecated — leftovers in existing config files are silently ignored (no error) and startup
> prints `[INFO] 已弃用 JSONL 日志通道，统一使用 SQLite 持久化` (JSONL log channel deprecated; SQLite persistence only).

### TLS versions and legacy clients

- **TLSv1.3 by default**: `server.tls.minVersion` for DoT and DoH defaults to `TLSv1.3`, so only TLS 1.3 clients negotiate; DoQ is fixed to TLS 1.3 per RFC 9250.
- **Legacy transition**: to onboard TLS 1.2-only devices, explicitly set `minVersion: TLSv1.2` (the server then offers 1.2/1.3). This only relaxes the version floor — no weak suites are ever introduced; modern ECDHE/AEAD suites only, at any configuration.
- **Unsupported clients**: legacy clients implementing only `TLS_RSA_*` static-RSA key exchange (no forward secrecy) or CBC-only suites cannot handshake and are intentionally unsupported; route such devices through DoH (whose HTTPS stack usually has broader suites) or upgrade the system TLS stack.
- **DoT contract**: DoT never negotiates ALPN (RFC 7858), regardless of the minVersion setting; SSLv3/TLSv1/TLSv1.1 are rejected under every configuration.

---

## Web Admin REST API

Everything except login and static pages requires the header `Authorization: Bearer <token returned by login>`.

| Method | Path | Description |
|------|------|------|
| POST | /api/auth/login | Anonymous login, returns a token (valid 8h) |
| POST | /api/auth/logout | Invalidate the current session |
| GET | /api/auth/me | Current session info |
| GET | /api/status | DNS/Web ports and runtime status |
| GET | /api/queries?q=&status=&reason=&limit=N | Most recent query logs (fuzzy search by domain/client + status/reason filters) |
| GET | /api/queries/detail?id=<epochMillis> | Single query detail |
| GET | /api/stats?topN=N | Query statistics and top domains |
| GET | /api/v1/zones/status | Zone status: view list (default/v4_/v6_) with per-view zone and record counts |
| POST | /api/v1/zones/upload?view= | Upload a BIND-format `.zone` file (multipart field `file`; full overwrite + hot reload, ZONE WRITE) |
| GET | /api/v1/zones/export/{view}/{zoneName} | Export a single zone (`text/plain`, `filename="<zoneName>.zone"`; raw on-disk bytes, re-importable losslessly) |
| GET | /api/v1/zones/export/{view} | Export every zone in a view (`application/zip`, entries `<view>/<zoneName>.zone`; `GET /api/v1/zones/export?view=` is the equivalent query form) |
| GET | /api/v1/zones/export | Export all views (`application/zip`, `zones-all-<yyyyMMddHHmmss>.zip`, keeps the two-level view directory layout) |
| POST | /api/v1/zones | Create an empty zone skeleton (body: zoneName + view + type) |
| POST | /api/v1/zones/views | Create a subnet view (body: cidr, e.g. `10.0.0.0/16` → `v4_10.0.0.0_16`) |
| PUT | /api/v1/zones/views/{view}/name | Rename a view's display name |
| DELETE | /api/v1/zones/views/{view} | Delete a view and all its zones (`default` cannot be deleted) |
| GET/POST/PUT/DELETE | /api/v1/zones/{view}/{zoneName}/records | Record CRUD |
| PUT | /api/v1/zones/{view}/{zoneName}/move | Move a zone across views |
| DELETE | /api/v1/zones/{view}/{zoneName} | Delete a single zone |
| GET | /api/rules?group= | Read a list's local rule text, counts, and upstream source status (group=blocklist/allowlist/rewrite/custom) |
| POST | /api/rules | Append rule text (body: content + group=blocklist/allowlist/rewrite/custom); persists to `data/filters/user-rules.tsv` and hot-rebuilds the filter engine asynchronously |
| PUT | /api/rules | Replace an entire rule group with text (group=blocklist/allowlist/rewrite/custom) |
| GET | /api/rules/sources | HTTP(S) remote rule sources and their download status |
| GET | /api/v1/logs/{type}?from=&to=&keyword=&limit=&offset= | Comprehensive log paging (type=audit/error/runtime/slow; epoch-millisecond range + keyword match; 50 rows by default, hard cap 500; returns items/total) |
| GET | /api/v1/logs/settings | Read the error-level threshold, slow-query threshold and hard row caps |
| PUT | /api/v1/logs/settings | Update log thresholds dynamically (body: errorLogThreshold/slowLogThresholdMs); applied immediately and persisted to `log-settings.properties` |
| POST | /api/rules/sources | Add a remote source (name + url + group + intervalSeconds + enabled); fetched concurrently on schedule, with automatic Adblock/hosts/plain-domain/mixed format detection |
| PUT | /api/rules/sources | Bulk-sync upstream list items per group (group + sources[{name,url}] + intervalSeconds + enabled; intervalSeconds=0 disables auto-update; legacy urls arrays accepted) |
| DELETE | /api/rules/sources?id= | Delete a remote source and clear its cache |
| POST | /api/rules/sources/refresh[?id= or ?group=] | Refresh one source, one group, or all — immediately |
| GET | /api/plugins | Loaded plugins |
| GET | /api/config | Config tree (sensitive fields masked) |
| PUT | /api/config | Incremental patch update (deep merge, atomic whole-tree validation); on success written back to the startup config file (YAML/JSON), survives restarts |
| POST | /api/system/restart | Async restart of DNS/Web services (Settings → General → System): re-reads config and rebinds ports |
| POST | /api/system/shutdown | Async shutdown and process exit (Settings → General → System) |
| GET | /api/system/info | System status: uptime, thread count, load, memory/GC, OS and Java versions |
| POST | /api/upstream/reset | Reset circuit-breaker counters and Trend-Prediction RTT integrals for all upstreams (config unchanged) |
| POST | /api/maintenance/clear-query-log | Clear the in-memory query-log buffer and truncate the SQLite query_logs table (statistics untouched) |
| POST | /api/maintenance/clear-stats | Clear statistics: metric counters, 24h log stats & rankings, and all home-page performance metrics (lifetime totals and 12h history included) |
| GET | /api/connections | Active connections per protocol (TCP / DoT / DoH / YiANLink / total) |
| GET | /api/metrics | Metric counters, average latency, live QPS, cache hit rate, protocol share, upstream stats |
| GET | /api/metrics/performance | Home-page performance (refresh every ~5s): Peak QPS card = highest 60-second window average since startup (`peakQps.lifetime`, monotonically non-decreasing; `peakQps.value` is the last-1h window peak for diagnostics only), 60-second P50/P95/P99/P999, parse failures in three scopes (60s `total/rate`, current-hour `currentHour`, since-startup `lifetime` = card value) and a 5s × 60-point realtime series |
| GET | /api/metrics/history | Home-page last-12h series (refresh every ~30s): per-second QPS (43200 points) + hourly queries/blocked/failures/peak QPS/cache hit rate (12 points each, single-hour metrics) |
| GET | /index.html | Admin UI (anonymous) |

### Zone & Export

- **Import**: `POST /api/v1/zones/upload?view=<view>` accepts a BIND-format `.zone` file (multipart field `file`), fully overwriting `data/zones/<view>/<zoneName>.zone` and hot-reloading; `view` is `default` or a `v4_*` / `v6_*` directory derived from the subnet.
- **Export (read-only)**: three granularities — single zone (`.zone` file), per-view zip, all-views zip. Zip entries are always the two-level `<view>/<zoneName>.zone`, mirroring the on-disk layout, so a whole archive can be extracted back into `data/zones/` or each file re-imported. Export only reads raw disk bytes: it never modifies zone data, never triggers a hot reload, and never takes the write lock.
- **Format compatibility**: exported content is byte-identical to what import writes (SOA/NS skeleton records included), so an exported `.zone` round-trips losslessly through `POST /api/v1/zones/upload`.
- **Path safety**: `view` / `zoneName` share the exact whitelist and normalization checks used by import — `../`, absolute paths and illegal characters are rejected; zip entry names are built solely from on-disk filenames, never from external input.
- **Edge cases**: with no `data/zones` root (a deployment that never imported a zone) an all-views export returns 200 with an empty zip; an unknown view returns 404 `VIEW_NOT_FOUND`; an unknown zone returns 404 `ZONE_NOT_FOUND`.
- **Permissions & audit**: export requires the ZONE resource READ permission (derived automatically for GET — `HttpRouter` defaults GET to READ when no explicit need is declared), otherwise 403; when the audit service is wired, every export records a `ZONE_EXPORT` audit event (operator, client IP, scope, zone count) to trace “who exported zone data”, distinct from the write-path `ZONE_UPDATE`.

### Home Monitoring Semantics

- **Two chart granularities**: realtime = 5s × 60 points (live QPS and latency percentiles over the last 5 minutes; empty buckets render as `null`); hourly = 3600s × 12 points (queries/blocked/failures/peak QPS/cache hit rate — each point is a **single-hour metric**, not a cumulative sum).
- **Cumulative cards**: the DNS query count, parse-failure count and peak-QPS card values are all **since-startup totals/maxima** (monotonically non-decreasing, never pulled down by a sliding window); their charts still show the historical distribution.
- **Blocked semantics**: only **blocklist + custom blocks** (filter action `BLOCK_NXDOMAIN`) count as blocked; allowlist passes, rewrites (`REWRITE_A/AAAA`, `CUSTOM_CNAME`) and Split-DNS upstream routing are excluded.
- **Failure semantics**: NXDOMAIN is a normal business response and never counts as a failure; only SERVFAIL / REFUSED / network-layer errors count, and active blocking never does.
- **Clear statistics**: one click wipes metric counters, 24h log stats & rankings, and every home-page performance metric (QPS buffers, peak/failure lifetime, latency histograms, hourly history buckets, realtime series); counting restarts from zero. Field-level details: `docs/performance-metrics.md`.

---

## Runtime Requirements & Known Limits

- **Primary supported platform**: **Windows 11** (full regression, smoke and the IPv6 dual-stack
  acceptance run were completed on it); mainstream **Linux** distributions are also supported via the
  equivalent Maven / `java -jar` commands below.
- **IPv6 listening (since v1.1.0-Beta2)**: `server.ipv6Enabled` defaults to `false`, keeping behaviour
  identical to earlier releases. When enabled, the IPv4 wildcard `0.0.0.0` switches to `[::]` and each
  listener tries `IPV6_V6ONLY=false` before bind where the JDK offers the option (HotSpot does;
  IBM Semeru/OpenJ9 lacks it and falls back to OS defaults with a one-time WARN).
  **On Windows 11 the IPv6 dual-stack behaviour of `[::]` matches the operating-system expectation
  (measured: IPv4 and IPv6 clients are both served); verify other systems such as macOS as needed.**
- **Web admin limit**: built on JDK `HttpServer`, which exposes no socket-option channel. With
  `server.ipv6Enabled=true` and `web.bindAddress: 0.0.0.0` the admin face also binds `[::]`;
  set `web.bindAddress` explicitly to `127.0.0.1` to keep local IPv4-only management access
  (that is already the default).

## Building from Source

### Prerequisites

| Dependency | Version | Notes |
|------|------|------|
| JDK | 21+ | Configure `JAVA_HOME` and put `java` on `PATH` (compiled with `--release 21`; newer JDKs work) |
| Maven | 3.6+ | Install globally with `mvn` on `PATH`; the build uses the in-repo `maven-settings.xml` (Aliyun mirror + local repo config) — no changes to your global settings |

> **Cross-platform note**: the Java code and its runtime are fully cross-platform; `build.ps1` / `smoke.ps1` are currently Windows PowerShell scripts. Linux / macOS users can run the equivalent Maven commands directly (below).

### Build & Test

```powershell
# Full build (compile + all unit tests + executable fat jar)
powershell -File "build.ps1" clean package

# Single-module tests (-am also builds its dependent modules — always required)
powershell -File "build.ps1" -pl dns-proxy -am clean test

# End-to-end smoke: boots UDP+TCP on random ports, 9 assertions
# (NOERROR/NXDOMAIN/REFUSED/CNAME/AAAA/Drop/TCP/response-chain rewrite/cache hit); run package first
powershell -File "smoke.ps1"
```

Linux / macOS equivalents:

```bash
mvn -s maven-settings.xml -B clean package          # full build
mvn -s maven-settings.xml -B -pl dns-proxy -am clean test
```

`build.ps1` injects `MAVEN_OPTS=-Daether.syncContext.named.factory=noop` before delegating to `mvn` (works around Maven file-lock contention in restricted environments; harmless everywhere else).

### Executable Fat Jar Packaging

The `package` phase uses maven-shade-plugin in the `dns-proxy` module to produce a single executable jar: merges all internal modules and third-party dependencies, stitches `META-INF/services` resources to preserve ServiceLoader extensions, strips dependency signature files and module-info, and writes:

```
Main-Class: com.example.dns.proxy.DnsGatewayApplication
Implementation-Version: 1.2.0-RC.2
```

---

## Project Structure

12 Maven reactor projects = 1 parent POM (`pom.xml`, aggregation + dependency management only) + these 11 code modules:

| Module | Responsibility |
|------|------|
| dns-server-api | DNS message/exchange/codec interface layer |
| dns-core | dnsjava codec implementation, response factories (NOERROR/NXDOMAIN/REFUSED/CNAME/A/AAAA) |
| plugin-api | Plugin extension points (DnsPlugin, request/response filters, upstream/cache/config/metrics Providers) |
| config | Layered YAML config loading with field-level validation (ConfigError list) |
| logging | Query log collection (SQLite query_logs persistence + in-memory ring buffer, async flush; JSONL channel removed since v1.1.0-Beta3) |
| storage-sqlite | SQLite persistence: auto-DDL for statistics/query_logs/audit_logs/error_logs/runtime_logs/slow_logs, bounded-queue async flush, time retention + hard row caps, restart recovery |
| metrics | In-memory metrics registry (counters/latency/gauges) + home-page performance facade (QPS ring buffer, peak & lifetime, latency percentile histograms, failure classification, 12h hourly buckets) |
| filter-engine | AdGuard-style rule parsing, blocklist/allowlist/rewrite matching, per-client-group filtering engine |
| upstream-resolver | UDP/TCP/DoT/DoH/YiAN-Link upstream transports, load balancing / Trend Prediction (RTT cost-energy + SWRR) / parallel requests, circuit-breaker health checks |
| cache | Frequency-aware dynamic TTL cache (access-frequency TTL scaling, negative caching, stats; `-Ddns.cache.engine=caffeine` falls back to Caffeine W-TinyLFU) |
| dns-proxy | UDP/TCP/DoT/DoH/DoQ/YiAN-Link proxy servers, query pipeline (filter → cache → Split DNS → upstream), main entry point |
| web-admin | Web admin REST API (JDK HttpServer + virtual threads, PBKDF2 passwords, Bearer sessions), including home monitoring, comprehensive logs (audit/error/runtime/slow), rule management, DNS protocol and system settings |

Boot entry `com.example.dns.proxy.DnsGatewayApplication` wires 12 steps in order: config load → metrics → query log → plugin loading → dynamic rule service → filter engine → cache → upstream forwarder → query pipeline → UDP/TCP listeners → secure transport (DoT/DoH/DoQ) → Web admin.

---

## Core Mathematical Models

Two core algorithms in this project run on explicit mathematical models: the "Trend Prediction" dynamic upstream scheduler (the `com.example.dns.upstream.scheduler` package in `upstream-resolver`) and the frequency-aware dynamic TTL cache (`FrequencyAwareCache` in the `cache` module). No hand-waving — every formula below maps 1:1 to the code.

### Upstream Scheduling: Trend Prediction (TREND_PREDICTION)

This calculus-based adaptive scheduling model applies only to the Trend Prediction upstream strategy; Load Balancing (ROUND_ROBIN, plain rotation) and Parallel Requests (PARALLEL, race every upstream and take the fastest) do not use it. Node weights are computed entirely by the background scheduler — zero manual tuning, no config knobs.

#### 1. Per-Node Time-Series Metrics (NodeMetrics)

Each upstream node keeps an immutable metrics snapshot, updated lock-free via `AtomicReference` CAS (one RTT sample per successful query, in milliseconds):

| Metric | Definition | Default |
|------|------|----------|
| μ (EMA RTT) | `μ(t) = α·rtt(t) + (1-α)·μ(t-1)` | α = 0.3 |
| v (first derivative, degradation velocity) | `v(t) = μ(t) - μ(t-1)`; positive means getting slower | — |
| a (second derivative, degradation acceleration) | `a(t) = μ(t) - 2·μ(t-1) + μ(t-2)` | — |
| σ (RTT standard deviation) | Sample standard deviation over the recent window (n-1 denominator) | window = 5 samples |
| Integral health window | Boolean ring buffer, one "not circuit-broken this cycle" record per second | N = 10 |

#### 2. Cost Energy Function J

```
J = exp(0.01·μ) + 2·max(0, v) + 1.5·|a| + σ/μ
```

| Term | What it punishes | Design intent |
|----|----------|----------|
| `exp(0.01·μ)` | Absolute RTT level | Grows roughly e× per extra 100ms of μ (exponential penalty) |
| `2·max(0, v)` | Upward trend | Only punishes slowdown (v>0); speedups earn nothing |
| `1.5·|a|` | Curvature / jitter | The harsher the degradation acceleration, the higher the cost |
| `σ/μ` | Relative dispersion | Coefficient of variation — a stability measure |

Cold-start completion: a node with no samples yet has μ=σ=0, where `σ/μ` is mathematically undefined; the implementation defines that term's contribution as 0 (no observation, no dispersion), leaving the other three terms untouched.

#### 3. Softmax Weights

```
logit_i = -0.5·J_i + ln(b_i)
W_i = exp(logit_i) / Σ_k exp(logit_k)
```

- `b` is the integral health bonus: only when the integral window is **full and all-healthy** (10 consecutive seconds without circuit breaking) does `b = 1.2`, otherwise `b = 1`. This is equivalent to multiplying the unnormalized weight by `b` before the Softmax.
- **Circuit-broken nodes get `W_i = 0` outright** (the `BackoffController` functional interface adapts `UpstreamHealth.isOpen`; nodes keyed by `host:port` authority).
- The numerical implementation exploits Softmax shift invariance (subtract the max logit before exponentiating), avoiding total underflow of `exp(-0.5·J)` into 0/0 when J is large; mathematically identical to the original formula.

#### 4. Quantized Publishing

- Normalized weights `W × 100` are rounded to integers in 0–100 and published into an `AtomicIntegerArray`; a healthy node with positive weight that rounds to 0 is bumped to 1, preventing quantization starvation.
- A background **single thread** (daemon `dns-weight-scheduler`) runs "sample → compute → publish" on a fixed **1-second** cadence; it publishes synchronously once at startup so weights aren't all zero during the first cycle; a failed cycle keeps the previous weights.
- The request path only reads that array (lock-free, zero allocation); computation and publishing never touch the query path.

#### 5. SWRR — Smooth Weighted Round-Robin (SmoothWeightedRoundRobinRouter)

On top of the published weights, Nginx-style smooth weighted round-robin prevents high-weight nodes from being picked in consecutive bursts:

```
Each round: current[i] += weight[i] (all eligible nodes)
Pick:       the node i* with the largest current
Deduct:     current[i*] -= Σ weight
```

- Concurrency semantics: two `addAndGet` calls per node per selection; the **sum of all current weights is strictly conserved** (net change of 0 per call), so long-run selection ratios converge exactly to the weight ratios. "Pick max" and "deduct" are not a single atomic operation — weaker instantaneous smoothness is a deliberate trade for keeping the query path free of a global lock.
- Zero-weight nodes (circuit-broken, or quantized to 0) are excluded from selection and their current weight reset to 0, preventing recovery-time streaks caused by historical debt; when every weight is 0, it returns -1 and the upper layer degrades.

### Cache: Frequency-Aware Dynamic TTL (FrequencyAwareCache)

This temperature-aware engine is the default; set the JVM flag `-Ddns.cache.engine=caffeine` to fall back to Caffeine (W-TinyLFU). Existing config fields and REST contracts stay untouched. Dynamic scaling still respects `minTtlSeconds/maxTtlSeconds` (min=0 or >=30, max=0 or <=86400; defaults 0/0 keep it fully enabled).

#### 1. Access Frequency f (Exponentially Decayed)

Every access to a domain's cache entry updates its frequency with a lock-free CAS (`AtomicReference` pointing at immutable data):

```
f ← f·exp(-λ·Δt) + 1        λ = ln2 / 300
```

- Half-life of 300 seconds: 5 idle minutes halve the heat — stale history can't prop up TTLs forever.
- Reads decay on the fly via `f·exp(-λ·(now - lastAccess))`; CAS retries take `max(now, lastAccess)` as the time base, so a clock setback can't over-decay the frequency.

#### 2. Multiplier Function mult(f)

A Michaelis-Menten-style saturation curve (k defaults to 100 — the `frequencyK` half-saturation point):

```
mult(f) = 2/3 + (1.75 - 2/3)·f/(f+k)
```

| f | mult(f) | Meaning |
|---|---------|------|
| 0 | 2/3 | Cold domains get shorter TTLs for faster turnover |
| k = 100 | 1.2083 (midpoint) | Minute-scale heat of a typical hot domain |
| → ∞ | 1.75 | TTL amplification ceiling for hotspots — upstreams still get re-verified periodically |

#### 3. TTL Pipeline & Bounds

```
ttlDyn = round(ttlBase · mult(f))
  → absolute safety clamp to [10, 86400] seconds
  → user bounds: truncate by maxCacheTime first, then lift by minCacheTime (0 = unlimited)
```

- The numeric path intercepts non-finite values and out-of-range results before `Math.round` — no relying on a tail clamp to rescue giant doubles.
- Dynamic floating is **enabled only when all** of the following hold: `minCacheTime == 0 or ≥ 30`; `maxCacheTime == 0 or ≤ 86400`; if both are > 0, `min ≤ max`. Otherwise the constructor logs a warning and falls back to classic logic: `applyUserBounds(clamp(ttlBase, 10, 86400), min, max)`.

#### 4. Negative Caching (NXDOMAIN) Semantics

NXDOMAIN entries only get the safety clamp and `maxCacheTime` truncation — **never lifted by `minCacheTime`**. This is a deliberate divergence from the positive-cache path: negative caching exists to "let a domain come back to life fast"; lifting by min would artificially stretch the "does not resolve" window for freshly registered domains.

#### 5. Capacity Eviction (Sampled Degradation)

When over capacity, 5 entries are sampled at random and the one with the lowest "decayed access score" is evicted — no full-table sort:

```
s ← 0.99·s + 1 (per hit)
```

The score's steady-state ceiling is ~100 (`1/(1-0.99)`), keeping cold vs. hot entries distinguishable across long uptimes; frequency `f` (drives TTL) and access score `s` (drives eviction) are two independent heat semantics.

---

## Plugin Extension

Implement `com.example.dns.plugin.DnsPlugin` from `plugin-api` and register via `META-INF/services/com.example.dns.plugin.DnsPlugin`:

- **Classpath providers**: embedded in the fat jar (shade's `ServicesResourceTransformer` guarantees SPI merging across jars)
- **External directory**: drop plugin jars into `plugins/` under the working directory — they load automatically

Plugins read their config section in `DnsPlugin.start(PluginContext)` via `pluginConfig()` (maps to YAML `plugins.<name>`); a plugin that fails to start only logs a warning — the service carries on.

---

## Tech Stack

Java 21 (virtual threads), Maven 3.6+, dnsjava 3.6.1, Caffeine 3.1.8, SnakeYAML 2.3, Jackson 2.18, Netty 4.1 (DoT/DoH transport + TLS via JDK SSLContext, zero native code), Kwik 0.8.6 (pure-Java QUIC for DoQ), BouncyCastle bcpkix (PEM key parsing), JUnit 5. The entire secure-transport chain is pure Java: one build runs directly on any distro (Alpine/musl included) and any architecture (x86/ARM) with zero native dependencies.

## Performance & Testing

- **Pure-blood cross-platform**: built on Java 21, 100% pure Java with zero native dependencies — first-class support for x86 and ARM64 (Raspberry Pi included).
- **Hard numbers**: on a Raspberry Pi 4B (ARM64) + Huawei BiSheng JDK 21, under 1200 concurrent connections of real-internet load:
  - **UDP**: 6599+ QPS at 95.6% success rate
  - **TCP**: 3974+ QPS at 99.2% success rate
  - Memory and GC rock steady — no OOM, near-zero pauses throughout the run.
- **Against the incumbents**: on identical hardware, every performance and connection-stability metric consistently beats mainstream open-source peers.

## Community Give-back

This project is open-sourced under Mulan PSL v2 — free for commercial use, modification, and closed-source redistribution.

But as a solo-driven infrastructure project, its growth depends on real feedback from the community. So we strongly encourage (never obligate): if you use this project in a commercial closed-source product or build on it, when circumstances allow, please consider:

- **Reporting real-world bugs**: high-concurrency workloads and unusual network environments make the best Issues and improvement proposals.
- **Giving back**: if this project has generated meaningful commercial value for you, support its growth with code (PRs), documentation, or sponsorship.

(Note: the above is a moral call for community reciprocity, not a legal obligation. You are fully entitled to use this project — freely, and even closed-source — without honoring it.)

## Disclaimer

1. This project is for learning, research, and lawful enterprise internal network management only.
2. Do not use it for anything that violates local laws or regulations (mass scanning, DDoS attacks, hijacking, etc.).
3. You assume all risks arising from misconfiguration or your network environment. The author is not liable for any direct or indirect losses.