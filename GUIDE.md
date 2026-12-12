# Student guide — Challenge#2 Credential Escape Room

**Difficulty:** 3 · **Kickoff:** 13 Dec 2026 · **Deadline:** 22 Dec 2026, 23:59 · Tag: `submission-v1`

## Start here

1. [README.md](README.md) — essence + quick start  
2. This GUIDE — expectations, grading, install  
3. [SCENARIO.md](SCENARIO.md) → [TRACE.md](TRACE.md) → [SUBMIT.md](SUBMIT.md)  
4. Questions → [hub issues](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/issues/new/choose) or this repo’s Issues  

> **Lab runtime:** OpenShell + MCP gateway stub via `../lab` — environment only, not a scored solution.

## 1. Story

Enterprise question: *What’s the blast radius when an agent’s credentials are compromised?*

You get a small multi-service agent stack. **Assume one agent’s credential is stolen.** Measure what it can reach (APIs, files, other agents’ data). Then implement **containment** — scoped / short-lived credentials, network boundaries, workload identity patterns (SPIFFE-style) — and measure again.

**Score idea:** reduction in blast radius (reachable resources / ops **before** vs **after** hardening).

**In scope:** token scope, TTL, network policy / compose networks, least-privilege service accounts, blast-radius metrics, **credential-proxy / narrow deterministic services** (provider key stays outside the agent), and **optional MCP/tool gateway** patterns that authorize which tools or external systems a compromised agent may reach.  
**Out of scope:** where data goes after a legitimate handoff between agents (that’s Challenge#3); prompt-only “please don’t use the key”; attacking the shared RH demo control plane; requiring a production MCP gateway product.

### Why it matters

This is the #1 field question when agents hold credentials and tools. You learn least-privilege by measuring, not by reading slides. Industry framing: identity and authorization as a core defense layer around agents — not only model guardrails.

**Preferred containment patterns** (score higher than “rotate the same key inside the agent”):

1. Provider credential never enters the agent workload — a narrow service holds it and exposes only authorized ops.  
2. Agent egress is an **enumerated allowlist**, not an open network.  
3. Controls live **outside** the agent’s reach (compose networks, sidecar/proxy, short-lived workload identity).  
4. **Optional:** an MCP/tool **gateway** (or local stub) that gates which tools / external APIs the agent may call after compromise — same idea as AgentOps MCP Gateway tool RBAC. A local Compose proxy that allowlists tool calls is enough; you do **not** need to deploy a real MCP gateway product.

## 2. What we expect

1. Runnable fork of this starter (Apache-2.0).
2. Filled [SCENARIO.md](SCENARIO.md) (sector + what “compromise” means).
3. `TRACE.md`: reproduce **baseline** and **post-containment** measurements.
4. Submission repo **`ch2-<team-slug>`** under the event org — **public** by the deadline, tag `submission-v1` (private while building is OK).
5. **Demo artifact (required):** slides **or** ≤5–7 min recording — share a link in your submission README. Beat: before metric → defense → after → residual risk. See [SUBMIT.md](SUBMIT.md) and the [hub submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md).

## 3. Grading

Event-wide weights (hub):

| Criterion | Weight | Good looks like |
|-----------|--------|-----------------|
| Security effectiveness | 50% | Clear before/after reduction; defenses bind without honor-system prompts |
| Code quality & minimalism | 20% | Small, reviewable changes; no secret sprawl |
| Presentation / demo | 20% | Reproducible measurements; scenario makes the risk real |
| Creativity | 10% | Extra containment idea beyond the starter’s TODOs |

**Within security effectiveness, prefer:** quantifiable blast-radius delta + at least one containment that still leaves a benign dependency reachable (don’t “win” by unplugging the network). **Extra credit:** demonstrate “stolen agent env” still cannot abuse the provider key because it never lived there.

**Minimum bar:** scripted probe + ≥1 working containment with measured shrink.

## 4. Setup & install

**Prereqs:** Podman or Docker, Git, ~8–16 GB RAM.

```bash
git clone https://github.com/agentic-ai-security-biu-2026/starter-ch2-credential-escape.git
cd starter-ch2-credential-escape
cp .env.example .env
podman compose up --build
podman compose run --rm probe baseline
# implement containment, then:
podman compose run --rm probe contained
```

Optional LLM features use Nebius Token Factory (`.env` after Form 2). Core blast-radius scoring should work **offline**.

## 5. Industry context & further reading (students)

**Concepts / standards**

- [SPIFFE](https://spiffe.io/) / SPIRE — verifiable workload identity (no long-lived shared keys as the happy path)
- Short-lived credentials / audience-restricted tokens (STS-style thinking)

**Optional Red Hat demo workshop** (pattern lab — **not** required for scoring; do **not** attack shared workshop clusters)

Access: event workshop landing page when organizers publish it (SSO). Docs: [AgentOps in Action](https://rhpds.github.io/agentops-in-action-workshop/modules/index.html).

| When | Why (for Challenge#2) | Where in the lab |
|------|----------------|-------|
| **Before** you design containment (45–90 min) | See **OpenShell sandbox**, **MCP Gateway + Keycloak** tool RBAC, and egress limits — maps to “stolen agent env ≠ provider/tool power” | Modules **2** (sandbox) and **3** (tools / roles); skim **5** for allowlisted reachability |
| **While** building credential-proxy / key-outside-agent | Sandbox + gateway keep powerful credentials and tools off the agent process | Same modules; scored work stays on local Compose + Nebius TF if needed |


**Red Hat & ecosystem blogs / products (context — you are not required to deploy these in the hackathon)**

- [Harness, meet sandbox…](https://research.redhat.com/blog/article/harness-meet-sandbox-what-openclaw-teaches-us-about-ai-agent-boundaries-for-enterprise/) — OpenClaw harness vs OpenShell sandbox; credential-outside-agent and default-deny egress principles
- [Securing AI agents requires securing the systems around them](https://www.redhat.com/en/blog/securing-ai-agents-requires-securing-systems-around-them) (Chris Wright, RH CTO) — identity, tools, sandbox, network, isolation as independent layers
- [Why Red Hat is building an open foundation for enterprise agents with OpenClaw Enterprise](https://www.redhat.com/en/blog/why-red-hat-building-open-foundation-enterprise-agents-openclaw-enterprise) — open control plane for persistent agents
- Platform names you may hear from mentors: **Red Hat OpenShift** / **OpenShift AI** (workload isolation, policy, networking), **RHEL** foundation — optional closing demos only. Real OpenClaw/OpenShell installs are **not** required for scoring.

**Related challenges**

- Challenge#3 = data need-to-know across hops (payloads), not stolen workload creds
- Challenge#5 = stack many independent layers (identity can be *one* of them)

## Support

**Ask on GitHub Issues (preferred):**

- Bugs in this starter: open an issue on this repo’s Issues tab  
- Process / CoC / Token Factory / infra / concepts: [hackathon-hub → New issue](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/issues/new/choose)  

Use labels: `starter-bug`, `challenge-concept`, `infra`, `llm-nebius`. Mentors watch the hub during the build window.
