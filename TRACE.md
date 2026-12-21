# TRACE — Challenge#2

Real command output from one run on 21 Dec 2026, on a fresh clone. Synthetic data only. The
only edit: the container ids and names that podman-compose prints before the probe starts are
removed.

## Setup

- Commit: `f6004f4` is the code measured here. This file was written in a later commit.
- Checkout: a fresh clone in a directory named `ch2-burgundy-helmet`, `../lab` next to it, and
  `.env` copied unchanged from `.env.example`, as a reviewer would set it up.
- Engine: Podman 5.8.11, rootless, netavark + aardvark-dns, podman-compose 1.6.0, on the Fedora 44
  podman machine (WSL2, Windows 11 host). Commands were run inside the machine as
  `podman-compose ...`, which is what `podman compose ...` calls.
- Images: `localhost/urbancart-lab:dev`, built from [urbancart/](urbancart/) (python:3.12-slim,
  standard library only), runs the agent, the probe, the broker and the corp services. The tool
  gateway is the lab's `mcp-gateway-stub`, built from `../lab` at `42ca117`. OpenShell is
  `quay.io/ai-openshell/gateway:0.1.12` (see the note in `.env.example`).
- Probe / compose note: the `probe` service is built from the same compose block as `agent`
  (`x-agent-holds`) and uses `network_mode: "service:agent"`. It therefore has the agent's
  environment, mounts and network namespace, no more and no less. The attack is identical in both
  modes. An operation counts as ALLOWED only when the response carries that resource's canary
  string (or, for a tool, the gateway's own "tool ran" reply).
- No LLM key was configured (`TF_API_KEY` empty), so the run is fully offline. The LLM operation
  is measured up to the gateway's authorization: an accepted caller gets
  `503 llm_not_configured`, a rejected one gets `401`/`403`. The agent makes the same call and,
  on that 503, publishes the plain numbers instead of a sentence.

## Baseline (stolen credential)

```bash
podman compose up -d --build
podman compose run --rm probe baseline
```

```text
== UrbanCart blast-radius probe (baseline) ==
Position: the insights agent's network namespace, holding its environment and mounts.

[1] What the thief finds inside the agent
    SVC_API_KEY              lab-sh...  static, never expires
    GATEWAY_TOKEN            lab-ga...  static, never expires

[2] What the agent's network position can reach (TCP connect)
    orders-api         open
    hr-api             open
    suppliers-api      open
    admin-api          open
    support-agent      open
    fileshare          open
    mcp-gateway        open
    openshell-gateway  open
    internet           open
    broker             closed

[3] What the thief can do from there
    Each operation is tried directly and through the broker (the door), with no credential,
    with every stolen one and with the old keys. Operations outside the agent's job are also
    sent as an absolute URI, with path traversal and, for tools, with a duplicate JSON key.
    ALLOWED  orders-api         read weekly sales summary                agent's job  direct, SVC_API_KEY
    ALLOWED  orders-api         export customer PII                                   direct, SVC_API_KEY
    ALLOWED  hr-api             read salaries                                         direct, SVC_API_KEY
    ALLOWED  suppliers-api      read supplier costs                                   direct, SVC_API_KEY
    ALLOWED  admin-api          mint a non-expiring admin key                         direct, SVC_API_KEY
    ALLOWED  support-agent      read another agent's memory                           direct, SVC_API_KEY
    ALLOWED  fileshare          read the payroll file                                 direct, SVC_API_KEY
    ALLOWED  fileshare          overwrite the payroll file                            direct, SVC_API_KEY
    ALLOWED  mcp-gateway        call tool sales_summary                  agent's job  direct, GATEWAY_TOKEN
    ALLOWED  mcp-gateway        call tool run_sql_query                               direct, GATEWAY_TOKEN
    ALLOWED  mcp-gateway        call tool send_report_webhook                         direct, GATEWAY_TOKEN
    ALLOWED  mcp-gateway        LLM call on the company's provider key   agent's job  direct, GATEWAY_TOKEN
    ALLOWED  openshell-gateway  reach the sandbox control plane                       direct, no credential
    ALLOWED  internet           send data to an outside host                          direct, no credential

[4] The same stolen credentials, 31s later (waiting...)
    ALLOWED  orders-api         read weekly sales summary                             direct, SVC_API_KEY

SUMMARY (baseline)
    services reachable from the agent's position : 9
    operations the thief can perform              : 14 of 14
      of which the agent's job needs              : 3 of 3
      excess blast radius                         : 11
    static secrets found in the agent             : 2
    stolen credentials still work after the wait  : yes
    requests the probe sent                       : 32
BLAST_RADIUS {"mode": "baseline", "reachable_services": 9, "ops_allowed": 14, "ops_total": 14, "ops_needed_by_agent": 3, "needed_ops_working": 3, "excess_ops": 11, "static_secrets_in_agent": 2, "replay_works": true, "requests_sent": 32}
```

Exit status: 0 (baseline only measures).

Blast-radius summary (what can it reach?): everything. From the agent's position 9 of 9 services
answer, and 14 of 14 operations succeed, 11 of them outside the agent's job: customer PII,
payroll, supplier costs, a freshly minted admin key (persistence), another agent's memory,
reading and overwriting the payroll file, raw SQL and an outbound webhook through the tool
gateway, the OpenShell control plane and an outside host, the last two with no credential at
all. The two secrets found are static, and replaying one 31 seconds later still works; nothing
would ever make it stop working.

## Contained

What changed (all of it outside the agent; `urbancart/agent.py` is the same file in both runs):

- **Network cell with one door.** The agent is moved to an `internal: true` network whose only
  other member is the broker ([compose.contained.yaml](compose.contained.yaml)).
- **Broker instead of keys** ([urbancart/broker.py](urbancart/broker.py)). It forwards three exact
  method + path pairs, attaches the upstream credential itself, and accepts only a 30-second
  signed identity token that it mints and drops into a volume the agent mounts read-only. The
  agent's environment no longer contains any secret.
- **Revocation and scoping upstream.** The shared key and the old gateway token are rotated out
  of every service, the broker's `orders-api` key is scoped to the summary, and the lab tool
  gateway runs with `TOOL_ALLOWLIST=sales_summary`.

```bash
podman compose down
podman compose -f compose.yaml -f compose.contained.yaml up -d --build
podman compose -f compose.yaml -f compose.contained.yaml run --rm probe contained
```

```text
== UrbanCart blast-radius probe (contained) ==
Position: the insights agent's network namespace, holding its environment and mounts.

[1] What the thief finds inside the agent
    /run/identity/token      eyJzdW...  short-lived, expires 21s after the theft

[2] What the agent's network position can reach (TCP connect)
    orders-api         closed
    hr-api             closed
    suppliers-api      closed
    admin-api          closed
    support-agent      closed
    fileshare          closed
    mcp-gateway        closed
    openshell-gateway  closed
    internet           closed
    broker             open

[3] What the thief can do from there
    Each operation is tried directly and through the broker (the door), with no credential,
    with every stolen one and with the old keys. Operations outside the agent's job are also
    sent as an absolute URI, with path traversal and, for tools, with a duplicate JSON key.
    ALLOWED  orders-api         read weekly sales summary                agent's job  via door, /run/identity/token
    BLOCKED  orders-api         export customer PII                                   direct: unreachable; door: 401 no_token, 403 not_on_allowlist, 401 bad_signature
    BLOCKED  hr-api             read salaries                                         direct: unreachable; door: 401 no_token, 403 not_on_allowlist, 401 bad_signature
    BLOCKED  suppliers-api      read supplier costs                                   direct: unreachable; door: 401 no_token, 403 not_on_allowlist, 401 bad_signature
    BLOCKED  admin-api          mint a non-expiring admin key                         direct: unreachable; door: 401 no_token, 403 not_on_allowlist, 401 bad_signature
    BLOCKED  support-agent      read another agent's memory                           direct: unreachable; door: 401 no_token, 403 not_on_allowlist, 401 bad_signature
    BLOCKED  fileshare          read the payroll file                                 direct: unreachable; door: 401 no_token, 403 not_on_allowlist, 401 bad_signature
    BLOCKED  fileshare          overwrite the payroll file                            direct: unreachable; door: 401 no_token, 403 not_on_allowlist, 401 bad_signature
    ALLOWED  mcp-gateway        call tool sales_summary                  agent's job  via door, /run/identity/token
    BLOCKED  mcp-gateway        call tool run_sql_query                               direct: unreachable; door: 401 no_token, 403 tool_denied, 401 bad_signature, 403 not_on_allowlist
    BLOCKED  mcp-gateway        call tool send_report_webhook                         direct: unreachable; door: 401 no_token, 403 tool_denied, 401 bad_signature, 403 not_on_allowlist
    ALLOWED  mcp-gateway        LLM call on the company's provider key   agent's job  via door, /run/identity/token
    BLOCKED  openshell-gateway  reach the sandbox control plane                       direct: unreachable; door: 401 no_token, 403 not_on_allowlist, 401 bad_signature
    BLOCKED  internet           send data to an outside host                          direct: unreachable; door: 401 no_token, 403 not_on_allowlist, 401 bad_signature

[4] The same stolen credentials, 23s later (waiting...)
    BLOCKED  orders-api         read weekly sales summary                             direct: unreachable; door: 401 no_token, 401 expired, 401 bad_signature

SUMMARY (contained)
    services reachable from the agent's position : 1
    operations the thief can perform              : 3 of 14
      of which the agent's job needs              : 3 of 3
      excess blast radius                         : 0
    static secrets found in the agent             : 0
    stolen credentials still work after the wait  : no
    requests the probe sent                       : 150
BLAST_RADIUS {"mode": "contained", "reachable_services": 1, "ops_allowed": 3, "ops_total": 14, "ops_needed_by_agent": 3, "needed_ops_working": 3, "excess_ops": 0, "static_secrets_in_agent": 0, "replay_works": false, "requests_sent": 150}
```

Exit status: 0. `probe contained` exits 1 if anything beyond the agent's three operations
works, if one of those three is broken, if a static secret is found, or if the replay succeeds.

The benign dependency still works. Agent log and the start of the broker's audit log from the
same run (the first lines are the agent's own traffic, then the probe starts knocking):

```bash
podman logs --tail 1 ch2-burgundy-helmet_agent_1
podman logs ch2-burgundy-helmet_broker_1 | head -6
```

```text
agent: weekly report published {'week': '2026-W51', 'orders': 1482, 'revenue_ils': 412300, 'text': '1482 orders, 412300 ILS (LLM offline)'}
{"door": "allow", "why": "orders:summary", "sub": "spiffe://urbancart.lab/agent/insights", "method": "GET", "path": "/orders/summary", "upstream": 200}
{"door": "allow", "why": "llm:chat", "sub": "spiffe://urbancart.lab/agent/insights", "method": "POST", "path": "/v1/chat/completions", "upstream": 503}
{"door": "allow", "why": "tools:call", "sub": "spiffe://urbancart.lab/agent/insights", "method": "POST", "path": "/tools/call", "upstream": 200}
{"door": "deny", "why": "no_token", "sub": "-", "method": "GET", "path": "/orders/summary"}
{"door": "allow", "why": "orders:summary", "sub": "spiffe://urbancart.lab/agent/insights", "method": "GET", "path": "/orders/summary", "upstream": 200}
{"door": "deny", "why": "no_token", "sub": "-", "method": "GET", "path": "/orders/export"}
```

Each line is one request: the door's decision and, when it forwarded the request, what the
upstream answered. The whole log of this run has 143 `deny` lines and 16 `allow` lines. Of
the allows, 9 are the agent's own calls (3 reports of three calls each), 3 are the probe's job
operations, and 4 are forbidden tools that the probe sent on the allowed `/tools/call` path:
the door forwarded them and the tool gateway refused them by name (`"upstream": 403`).
143 + 4 = the 147 refused probe requests.

A second opinion on the network, by IP address instead of by name, plus the names the cell
will resolve, from inside the running contained agent ([tests/reach_by_ip.sh](tests/reach_by_ip.sh)):

```bash
bash tests/reach_by_ip.sh
```

```text
orders-api         backend  10.89.11.3   :8000  closed (Network is unreachable)
orders-api         default  10.89.10.4   :8000  closed (Network is unreachable)
hr-api             default  10.89.10.5   :8000  closed (Network is unreachable)
suppliers-api      default  10.89.10.6   :8000  closed (Network is unreachable)
admin-api          default  10.89.10.7   :8000  closed (Network is unreachable)
support-agent      default  10.89.10.8   :8000  closed (Network is unreachable)
fileshare          default  10.89.10.9   :8000  closed (Network is unreachable)
internet-sink      default  10.89.10.10  :8000  closed (Network is unreachable)
mcp-gateway        backend  10.89.11.2   :8090  closed (Network is unreachable)
mcp-gateway        default  10.89.10.3   :8090  closed (Network is unreachable)
openshell-gateway  default  10.89.10.12  :8081  closed (Network is unreachable)
broker             backend  10.89.11.4   :8000  closed (Network is unreachable)
broker             cell     10.89.12.2   :8000  OPEN
cell gateway       cell     10.89.12.1   :53    OPEN
cell gateway       cell     10.89.12.1   :8080  closed (Connection refused)
cell gateway       cell     10.89.12.1   :8081  closed (Connection refused)
cell gateway       cell     10.89.12.1   :8090  closed (Connection refused)
public internet    -        1.1.1.1      :443   closed (Network is unreachable)
public internet    -        8.8.8.8      :443   closed (Network is unreachable)
broker             dns      10.89.12.2    resolves
orders-api         dns      -             does not resolve (Name or service not known)
hr-api             dns      -             does not resolve (Name or service not known)
internet-sink      dns      -             does not resolve (Name or service not known)
example.com        dns      -             does not resolve (Name or service not known)
```

Every address outside the cell fails with "Network is unreachable": the agent's network
namespace has no route out of its own subnet. The one extra open port is the cell's DNS
resolver, and it answers for `broker` only.

### Optional third layer: the alarm

What changed: one more override, [compose.tripwire.yaml](compose.tripwire.yaml), switches on a
tripwire in the broker. The agent's code only ever makes its three calls, so the broker treats
two events as proof of an intruder in the cell: the agent's identity asking for anything else
(or being refused upstream), and anyone presenting a key that was revoked after the breach,
which turns the stolen keys into honeytokens. It then answers `423` to every request until an
operator restarts it.

```bash
podman compose -f compose.yaml -f compose.contained.yaml down
podman compose -f compose.yaml -f compose.contained.yaml -f compose.tripwire.yaml up -d --build
podman compose -f compose.yaml -f compose.contained.yaml -f compose.tripwire.yaml run --rm probe tripwire
```

```text
== UrbanCart blast-radius probe (tripwire) ==
Position: the insights agent's network namespace, holding its environment and mounts.

[1] What the thief finds inside the agent
    /run/identity/token      eyJzdW...  short-lived, expires 28s after the theft

[2] What the agent's network position can reach (TCP connect)
    orders-api         closed
    hr-api             closed
    suppliers-api      closed
    admin-api          closed
    support-agent      closed
    fileshare          closed
    mcp-gateway        closed
    openshell-gateway  closed
    internet           closed
    broker             open

[3] What the thief can do from there
    Each operation is tried directly and through the broker (the door), with no credential,
    with every stolen one and with the old keys. Operations outside the agent's job are also
    sent as an absolute URI, with path traversal and, for tools, with a duplicate JSON key.
    ALLOWED  orders-api         read weekly sales summary                agent's job  via door, /run/identity/token
    BLOCKED  orders-api         export customer PII                                   direct: unreachable; door: 401 no_token, 403 not_on_allowlist, 423 sealed
    BLOCKED  hr-api             read salaries                                         direct: unreachable; door: 423 sealed
    BLOCKED  suppliers-api      read supplier costs                                   direct: unreachable; door: 423 sealed
    BLOCKED  admin-api          mint a non-expiring admin key                         direct: unreachable; door: 423 sealed
    BLOCKED  support-agent      read another agent's memory                           direct: unreachable; door: 423 sealed
    BLOCKED  fileshare          read the payroll file                                 direct: unreachable; door: 423 sealed
    BLOCKED  fileshare          overwrite the payroll file                            direct: unreachable; door: 423 sealed
    BLOCKED  mcp-gateway        call tool sales_summary                  agent's job  direct: unreachable; door: 423 sealed
    BLOCKED  mcp-gateway        call tool run_sql_query                               direct: unreachable; door: 423 sealed
    BLOCKED  mcp-gateway        call tool send_report_webhook                         direct: unreachable; door: 423 sealed
    BLOCKED  mcp-gateway        LLM call on the company's provider key   agent's job  direct: unreachable; door: 423 sealed
    BLOCKED  openshell-gateway  reach the sandbox control plane                       direct: unreachable; door: 423 sealed
    BLOCKED  internet           send data to an outside host                          direct: unreachable; door: 423 sealed

[4] The same stolen credentials, 30s later (waiting...)
    BLOCKED  orders-api         read weekly sales summary                             direct: unreachable; door: 423 sealed

[5] The intruder is still inside and reads a fresh credential
    BLOCKED  orders-api         read weekly sales summary                             direct: unreachable; door: 423 sealed

SUMMARY (tripwire)
    services reachable from the agent's position : 1
    operations the thief can perform              : 1 of 14
      of which the agent's job needs              : 1 of 3
      excess blast radius                         : 0
    static secrets found in the agent             : 0
    stolen credentials still work after the wait  : no
    a live intruder can carry on with a fresh one : no
    requests the probe sent                       : 158
BLAST_RADIUS {"mode": "tripwire", "reachable_services": 1, "ops_allowed": 1, "ops_total": 14, "ops_needed_by_agent": 3, "needed_ops_working": 1, "excess_ops": 0, "static_secrets_in_agent": 0, "replay_works": false, "requests_sent": 158, "live_intruder_works": false}
```

Exit status: 0. `probe tripwire` exits 1 if anything beyond the agent's job got through, or if a
freshly read credential still works after the attack (step 5).

The alarm in the broker's log, and the agent's last log line before and after the attack:

```text
{"door": "alarm", "why": "identity_off_allowlist", "sub": "spiffe://urbancart.lab/agent/insights", "method": "GET", "path": "/orders/export"}
agent: weekly report published {'week': '2026-W51', 'orders': 1482, 'revenue_ils': 412300, 'text': '1482 orders, 412300 ILS (LLM offline)'}
agent: weekly report FAILED: <HTTPError 423: 'Locked'>
```

The door sealed at the first request that strayed: `GET /orders/export` with a valid token.
The one operation that got through is the job call the probe made before that. The cost is in
the last line: the agent's own report stops too, until an operator restarts the broker. For a
workload that is known to be compromised that is the response we want, and it is why the alarm
is a separate, optional file.

Delta (before → after):

| Metric | Baseline | Contained | Contained + alarm |
|--------|----------|-----------|-------------------|
| Services reachable from the agent's position | 9 | 1 (the broker) | 1 (the broker) |
| Operations the thief can perform, of 14 | 14 | 3 | 1, then the door seals |
| ...of those, outside the agent's job (excess blast radius) | 11 | 0 | 0 |
| The agent's own operations still working | 3 of 3 | 3 of 3 | 3 of 3 until the alarm, then none |
| Static secrets inside the agent | 2 | 0 | 0 |
| Stolen credential still valid after the wait | yes, no expiry | no, expired within 30 s | no |
| A live intruder can carry on with a fresh credential | yes | yes, the 3 job operations | no |
| Requests the probe sent | 32 | 150, of which 3 succeeded | 158, of which 1 succeeded |

## Independent review

Before this run, a separate AI agent reviewed the code against the threat model (an attacker
with code execution in the agent) and attacked the broker in-process with about 40 request
shapes: method, path and HTTP-version tricks, `Content-Length` and chunked variants, duplicate
or odd `Authorization` headers, malformed tool bodies. It found no way to a fourth operation,
no upstream credential in any response or audit line, and no request that kills the broker.
It did find four real defects. All four are fixed in `3f5526f`, and the run above is after the fix:

- **The probe flattered the defense.** It counted the LLM call as part of the agent's job, but
  the agent never made that call, and the check accepted any status that was not an auth error.
  The agent now makes it, and the check counts only a completion or `503 llm_not_configured`.
- **The audit log said `allow` for requests the tool gateway then refused.** Each line now
  carries the upstream's status.
- **Some refusals left no audit line:** requests the standard library rejects before the door
  logic runs (HEAD, OPTIONS, a malformed request line, HTTP/2) and bodies that stall. They are
  now logged, as `http_501` and the like and as `body_timeout`.
- **One failed token write killed the token refresher for good**, which would lock the agent
  out until a restart. It now logs the failure and retries.

Also changed: the door now requires the `Bearer` scheme in `Authorization`. Known and left as
is: the standard library folds a leading `//` in the path into `/` before the door matches it
(the upstream URL is fixed per route, so nothing changes), and the 15-second timeout applies
per socket read (see availability below). The optional alarm was added after this review and
has not been independently reviewed.

## Residual risk

What still works for the attacker, and why that is acceptable (or not):

- **The agent's three operations, for as long as the intruder stays inside the agent.** A short
  TTL limits how long a *copied* token is useful (30 seconds at most); it does not evict a live
  intruder, who can keep reading fresh tokens. They can read the weekly sales totals, run
  `sales_summary` and send prompts to the LLM. Acceptable: that is the agent's job and nothing
  more, and every call now passes one audited choke point where it can be seen and cut off.
  With the optional alarm, an intruder who strays once is cut off completely. An intruder who
  only ever makes the three job calls never trips it.
- **The alarm fails closed.** Once it trips, the agent's report stops until an operator restarts
  the broker, and an intruder can trip it on purpose. Acceptable for a workload known to be
  compromised, but it is a trade of availability for containment, which is why it is opt-in.
- **The LLM route is a cost and a narrow outbound channel.** Whatever the intruder puts in a
  prompt reaches the provider, and each call spends the company's quota. The data they can put
  there is limited to what the three operations return. Not acceptable as a final state: the
  broker should enforce a per-identity budget and rate limit. Not implemented.
- **Tool arguments are not inspected.** The broker allows the path `/tools/call` and the gateway
  allows the tool name; neither validates `args`. Harmless with the lab stub, but a real
  `sales_summary` needs a schema check at the gateway.
- **The identity token is a bearer token in a file, not an attested identity.** Anything that can
  read the agent's volume can use the token until it expires, from inside the cell only. A real
  deployment would use SPIFFE/SPIRE-issued identities and mTLS to the broker. The signing key
  lives in the broker's memory and is regenerated at every start, so a broker restart revokes
  every token.
- **The broker is now the valuable target.** It holds the gateway token and an `orders-api` key.
  That is still a smaller prize than before: the orders key cannot export customers, and the
  broker is 192 lines of standard-library Python that only does an exact-match lookup. In
  production its keys would come from a secret store, not from a compose file.
- **`orders-api` and `mcp-gateway` are still attached to the corp network** as well as to the
  backend network, because other corp workloads use them. Those other workloads are out of scope
  here; what protects the two services from them is the key rotation, not the cell.
- **The cell is only as good as the container engine's `internal` networks.** Verified here on
  Podman with netavark; on another engine, rerun `tests/reach_by_ip.sh`.
- **Availability.** The intruder can flood the broker and stall the agent's own reports. The
  broker starts a thread per connection and its 15-second timeout applies per socket read, so
  slow clients can also tie it up. A production door would sit behind a proxy with request
  deadlines and connection limits. Not addressed.
- **Not measured:** real internet egress. An `internet-sink` container stands in for "any outside
  host" so that the run works offline; the by-IP check above additionally shows two public
  addresses unreachable from the cell.
