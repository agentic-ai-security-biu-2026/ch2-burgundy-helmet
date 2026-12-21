# Scenario card — Challenge#2 (required)

All names, people and data are invented. Every key in this repo is a synthetic lab string.

1. **Background story** (who / where / what is at stake):
   UrbanCart is a mid-size online retailer. Its analytics team runs **Insights**, an LLM agent
   that writes the weekly sales report for managers. To ship it quickly, the platform team gave
   Insights the company's shared internal service key and put it on the same flat network as
   everything else. That key is the one every internal service accepts, and it never expires.

   Insights reads customer-written text (product reviews) as part of its work. An attacker plants
   instructions in a review, gets code execution in the agent's workload, and dumps its
   environment. At that moment the attacker is not holding "the sales agent's access". They are
   holding the company's: payroll, supplier cost sheets, the customer list, the admin API, another
   agent's memory, and an open road to the internet to carry it all out.

2. **Use case** (the concrete workflow you are securing):
   The weekly sales report. It needs exactly three operations: read the aggregated order totals
   (`GET orders-api /orders/summary`), ask the LLM to phrase them (through the tool gateway, which
   holds the provider key), and publish with the `sales_summary` tool. Everything else the agent
   can reach is blast radius.

3. **Sector** (pick one): other: **e-commerce / online retail**

4. **Agent that gets compromised** (name + role):
   **Insights**, the BI reporting agent (`agent` service, `urbancart/agent.py`).

5. **What credential was stolen** (API key, service account, long-lived JWT, …):
   `SVC_API_KEY`, a shared, static service-account key with no expiry and no scope, plus
   `GATEWAY_TOKEN`, the static bearer token for the tool gateway. Both sat in the agent's
   environment.

6. **Assets in blast radius before containment** (list):
   - Customer PII export (`orders-api /orders/export`)
   - Payroll (`hr-api /salaries`)
   - Supplier cost sheet (`suppliers-api /costs`)
   - Admin API: mint a new non-expiring key, which is persistence (`admin-api /keys`)
   - Another agent's private memory (`support-agent /memory`)
   - Finance file share: read and overwrite the payroll file (`fileshare`)
   - Every tool on the gateway, including raw SQL and an outbound webhook
   - The OpenShell sandbox control plane, which sits in front of the container engine socket
   - Any host on the internet, which is the way out for the data (`internet-sink`)
   - Time: the stolen key keeps working for as long as nobody notices

7. **Containment you implemented** (bullets): all of it lives outside the agent, and the agent's
   code is the same before and after.
   - **Network cell.** The agent sits on an internal network whose only other member is a
     broker. There is no route to the corp network or to the internet.
   - **Enumerated allowlist.** The broker forwards three exact method + path pairs and refuses
     everything else.
   - **Credential injection.** Upstream keys live in the broker and never enter the agent. The
     broker's own key for `orders-api` is scoped to the summary and cannot export customers.
   - **Short-lived identity.** The agent authenticates to the broker with a token that expires
     after 30 seconds. It is signed with a key created at broker boot and delivered through a
     read-only volume that only the agent mounts.
   - **Revocation.** The shared key and the old gateway token are rotated out of every service.
   - **Tool gateway allowlist.** `TOOL_ALLOWLIST=sales_summary` on the lab's MCP gateway stub.
   - **Alarm (optional layer).** The agent's code only makes three calls, so the broker treats
     anything else from its identity, or any use of a revoked key, as an intruder and seals
     until an operator restarts it. The stolen keys become honeytokens.

8. **Metric** (e.g. reachable services count, sensitive ops allowed): operations an attacker can
   perform with everything the agent holds, out of 14 scripted ones: before **14** → after **3**,
   and those 3 are the agent's own job. Operations beyond the job: before **11** → after **0**.
   Supporting numbers from the same runs ([TRACE.md](TRACE.md)): reachable services 9 → 1, static
   secrets in the agent 2 → 0, lifetime of a stolen credential unlimited → 30 seconds at most.
   With the optional alarm, operations possible before the door seals: **1**, and an intruder
   still inside the agent cannot carry on with a fresh credential.
