# Challenge#2 — Credential Escape Room

**Team:** Burgundy Helmet

| Member | GitHub |
|--------|--------|
| Tohar Cohen | [toharcohen7](https://github.com/toharcohen7) |
| Daniel Jenudi | [danieljenudi](https://github.com/danieljenudi) |
| Harel Mizrahi | [HarelMiz](https://github.com/HarelMiz) |
| Meital Basael | [Meital1234](https://github.com/Meital1234) |
| Dvir Hadad | [dvirha9](https://github.com/dvirha9) |

**Demo:** [docs/demo-slides.pdf](docs/demo-slides.pdf) (10 slides: before metric, defense, after,
residual risk)

## The idea

UrbanCart's reporting agent, Insights, holds the company's shared service key. An attacker who
compromises the agent walks away with that key. We measure what the key reaches, then put the
agent in an escape room: a network cell with one door, a broker that allows three exact
operations, injects the real credentials itself, and only opens for a 30-second identity token.

The agent's code is identical before and after. Everything that changed is outside it:
[compose.contained.yaml](compose.contained.yaml) and [urbancart/broker.py](urbancart/broker.py).

## Result

The same scripted attack, run from the agent's own position before and after. Full output is
in [TRACE.md](TRACE.md).

| Metric | Baseline | Contained | Contained + alarm |
|--------|----------|-----------|-------------------|
| Operations the thief can perform, of 14 | 14 | 3 | 1, then the door seals |
| ...of those, outside the agent's job | 11 | **0** | **0** |
| The agent's own operations still working | 3 of 3 | 3 of 3 | 3 of 3 until the alarm |
| Services reachable from the agent's position | 9 | 1 (the broker) | 1 (the broker) |
| Static secrets inside the agent | 2 | 0 | 0 |
| Stolen credential still valid after the wait | yes, no expiry | no, expired within 30 s | no |
| A live intruder can carry on with a fresh credential | yes | yes, the 3 job operations | **no** |

In the contained run the probe sent 150 requests and 147 were refused. The three that got
through are the agent's job, and the agent kept publishing its report throughout.

The third column is an optional extra, [compose.tripwire.yaml](compose.tripwire.yaml). The
agent's code only ever makes its three calls, so the broker can treat anything else from the
agent's identity, or any use of a key that was revoked after the breach, as proof of an intruder.
It then seals and refuses everything until an operator restarts it. The stolen keys become
honeytokens, and an intruder who stays inside the agent is cut off at the first wrong move. The
price is that the agent's own report stops too, which is why this layer is opt-in.

## Before and after

```mermaid
flowchart LR
  agent["Insights agent<br/>holds SVC_API_KEY + GATEWAY_TOKEN<br/>(static, shared, no expiry)"]
  agent --> orders["orders-api"]
  agent --> hr["hr-api"]
  agent --> suppliers["suppliers-api"]
  agent --> admin["admin-api"]
  agent --> support["support-agent"]
  agent --> files["fileshare"]
  agent --> gw["mcp-gateway<br/>every tool"]
  agent --> shell["openshell-gateway"]
  agent --> net["internet"]
```

```mermaid
flowchart LR
  subgraph cell ["cell: internal network"]
    agent["Insights agent<br/>holds one 30 s token"]
  end
  subgraph backend ["backend: internal network"]
    orders["orders-api<br/>broker key scoped to /orders/summary"]
    gw["mcp-gateway<br/>TOOL_ALLOWLIST=sales_summary"]
  end
  agent -->|"3 allowlisted operations"| broker["broker: the door<br/>holds the upstream keys"]
  broker --> orders
  broker --> gw
  agent --x|"no route"| rest["hr-api · suppliers-api · admin-api · support-agent<br/>fileshare · openshell-gateway · internet"]
```

## Run it

Needs Podman with a compose provider (tested with rootless Podman 5.8 and podman-compose 1.6.0)
and the [`lab`](https://github.com/agentic-ai-security-biu-2026/lab) repo cloned **as a sibling**
of this one (`../lab`). No API key is needed, and once the images are built nothing calls out to
the internet. [GUIDE.md](GUIDE.md) has the event's full setup notes.

```bash
cp .env.example .env    # Podman rootless: DOCKER_SOCKET must name your uid (`id -u`), default 1000

# Before: the stolen key reaches everything
podman compose up -d --build
curl -sf http://127.0.0.1:8090/healthz
podman compose run --rm probe baseline

# After: the same attack from the same place
podman compose down
podman compose -f compose.yaml -f compose.contained.yaml up -d --build
podman compose -f compose.yaml -f compose.contained.yaml run --rm probe contained

# The agent still does its job, and the broker logged every refusal
podman compose -f compose.yaml -f compose.contained.yaml logs agent broker

# Optional: try every other container by IP address and by name from inside the contained agent
bash tests/reach_by_ip.sh

# Optional third layer: the alarm that seals the door at the first wrong move
podman compose -f compose.yaml -f compose.contained.yaml down
podman compose -f compose.yaml -f compose.contained.yaml -f compose.tripwire.yaml up -d --build
podman compose -f compose.yaml -f compose.contained.yaml -f compose.tripwire.yaml run --rm probe tripwire
```

`probe contained` exits non-zero unless the agent's three operations still work and nothing
else does, so it doubles as a regression check. Each probe run takes about 40 seconds, because
it holds the stolen credentials for half a minute and then replays them.

Two notes from running it ourselves:

- **OpenShell image.** `.env.example` pins `OPENSHELL_TAG=0.1.12`. The `latest` tag moved to
  0.1.13 on 16 Dec 2026, and that image exits at start because it ships no compute driver.
- **Windows.** Run the commands inside the podman machine (`podman machine ssh`, then `cd` to the
  repo under `/mnt/c/...`; `sudo dnf install -y podman-compose` once). podman-compose on the
  Windows side rewrites `/run/...` and `/tmp/...` bind sources into `C:\` paths, so the OpenShell
  gateway gets an empty directory instead of the engine socket. On Linux nothing special is
  needed.

The logic also has tests that need no containers:

```bash
python -m unittest discover -s tests
```

## How the probe measures

The probe ([urbancart/probe.py](urbancart/probe.py)) plays the attacker. It runs in the agent's
network namespace and is built from the same compose block as the agent, so it holds exactly
what the agent holds. It then:

1. loots every credential-shaped thing in the environment and the identity volume;
2. checks which services answer on the network;
3. tries 14 operations with every looted credential, directly and through the broker, including
   absolute-URI, path-traversal and duplicate-JSON-key tricks against the allowlist;
4. waits, then replays the credentials it looted at the start.

An operation counts as allowed only if the response carries that resource's canary string, so a
bare `200` is never enough.

## What is in the repo

| Path | What it is |
|------|------------|
| [compose.yaml](compose.yaml) | Baseline: the lab services plus UrbanCart on one flat network |
| [compose.contained.yaml](compose.contained.yaml) | The containment, as one override file |
| [compose.tripwire.yaml](compose.tripwire.yaml) | Optional alarm on top of the containment |
| [urbancart/broker.py](urbancart/broker.py) | The door: allowlist, credential injection, short-lived identity |
| [urbancart/probe.py](urbancart/probe.py) | The blast-radius probe |
| [urbancart/agent.py](urbancart/agent.py) | The Insights agent's job, unchanged between setups |
| [urbancart/assets.py](urbancart/assets.py) | Synthetic corp services with canary data |
| [tests/](tests/) | Container-free tests for the token, the door, the agent and the probe, and the by-IP reach check |
| [docs/](docs/) | Demo slides: PDF and the HTML they are printed from |
| [SCENARIO.md](SCENARIO.md) | The story and the compromise |
| [TRACE.md](TRACE.md) | Real probe output before and after, and the residual risk |
| [SUBMIT.md](SUBMIT.md) | Submission checklist |

All data is synthetic and every key in the repo is a made-up lab string. In a real deployment
the broker's upstream keys would come from a secret store, not from a compose file.

## License

Apache-2.0 — see `LICENSE`.
