# Sentinel Gate — Product & Engineering Specification

**Status:** Proposed MVP specification  
**Date:** 29 December 2026  
**Project name:** Sentinel Gate (working name; perform a name check before public release)

> **Positioning:** A self-hosted change-control platform for AI agents. Sentinel gives teams a central place to govern agent access, review consequential changes, verify target state, and inspect execution evidence.

---

## 1. Product overview

AI agents can call tools that modify shared resources such as databases, files and repositories. A basic permission check or approval prompt does not necessarily guarantee that the effect eventually executed is the same effect a human reviewed.

Sentinel Gate is a self-hosted control plane through which multiple AI agents access approved tools. It combines:

- MCP connectivity for agent-facing tools.
- Agent identity, credentials and revocation.
- Default-deny policy evaluation.
- Typed connectors for supported targets.
- Human approval through a web application.
- Plan-bound approvals and connector-specific precondition checks.
- Controlled execution and explicit handling of uncertain outcomes.
- Audit history and adversarial tests that inspect actual target state.

Sentinel is intended for small development teams and individual developers operating multiple agents against shared resources. It is not an enterprise policy platform, a general-purpose sandbox, or an LLM proxy.

### 1.1 Product principle

**Review the change, control the execution, verify the outcome.**

The central workflow is:

1. An agent requests an operation.
2. Sentinel authenticates the agent and evaluates policy.
3. For a consequential write, a connector creates a side-effect-free plan.
4. Sentinel stores the plan and binds approval to its canonical hash.
5. An authorized human reviews and approves or rejects it.
6. Before applying, Sentinel rechecks authorization and connector-specific preconditions.
7. The connector applies the operation under the strongest available target-side guarantees.
8. Sentinel records the outcome and evidence in the audit history.

### 1.2 Product differentiation

Sentinel must not claim that MCP gateways, approval queues, plan hashes, optimistic concurrency, or hash-chained logs are novel inventions.

Its intended differentiation is the integrated operational experience:

- One remotely accessible control plane for multiple agents.
- Separate agent and human interfaces with separate identities.
- Resource-aware change previews rather than approval of raw tool arguments alone.
- Explicit, documented differences in enforcement strength between connectors.
- Human-readable action history and execution evidence.
- A reproducible adversarial evaluation suite that verifies target state, not just API response codes.
- A practical self-hosted deployment using a small number of services.

This is a product and execution-quality position, not a claim of category or algorithmic novelty. Before public release, compare the implementation against current direct competitors, including sealedplan and existing MCP gateways.

---

## 2. Goals and non-goals

### 2.1 MVP goals

1. Run Sentinel as a remotely accessible, self-hosted service.
2. Allow multiple independently authenticated agents to connect over MCP Streamable HTTP.
3. Expose a separate authenticated admin API and web dashboard for human operators.
4. Support a small, explicit set of typed PostgreSQL and filesystem operations.
5. Evaluate every tool call using a default-deny policy.
6. Preview consequential writes without causing side effects.
7. Bind approvals to a canonical action plan.
8. Revalidate preconditions immediately before execution.
9. Prevent duplicate apply attempts for the same approved action.
10. Record decisions, approvals, transitions and outcomes.
11. Test security properties against real PostgreSQL and filesystem state.
12. Provide reproducible local development and remote deployment through Docker Compose.

### 2.2 Non-goals

The MVP will not:

- Detect prompt injection in model context.
- Inspect or control an agent's built-in terminal, browser or other bypass tools.
- Execute arbitrary shell commands.
- Accept arbitrary SQL from agents.
- Proxy arbitrary LLM traffic.
- Provide general network-egress filtering.
- Provide enterprise multi-tenancy.
- Implement a custom OAuth/OIDC identity provider.
- Support Kubernetes as a deployment requirement.
- Provide a general-purpose MCP pass-through proxy.
- Claim exactly-once execution across independent systems.
- Guarantee that filesystem operations have the same atomic precondition semantics as PostgreSQL operations.

### 2.3 Target users

Primary users are developers or small teams (approximately 1–20 people) running coding, data or operations agents against shared resources.

Typical use cases:

- A coding agent modifies files in a shared workspace.
- A data agent updates or deletes selected database rows.
- An operations agent performs a restricted set of filesystem operations.
- A human reviewer approves, rejects or investigates agent-proposed changes.

---

## 3. Product surfaces

Sentinel has two separately secured interfaces backed by one application.

### 3.1 Agent-facing MCP API

Purpose: allow registered agents to discover and invoke only the tools permitted by their identity and policy.

- Transport: MCP Streamable HTTP.
- Authentication: short-lived, revocable bearer tokens in the MVP.
- Agent identity is derived from the validated token, never from tool arguments.
- Tool schemas are strict and reject unknown fields.
- Tool discovery is a convenience; authorization is always repeated when a tool is called.
- Agent credentials are never returned to agents or included in tool results.

### 3.2 Human-facing admin API

Purpose: allow authenticated humans to manage the deployment and review actions.

Responsibilities:

- View dashboard summaries.
- View and inspect pending actions.
- Approve or reject pending actions.
- Inspect action state and event history.
- Register and revoke agents.
- Issue agent tokens.
- Inspect available tools and policy decisions.
- View policy configuration and validation status.

Agent tokens must not authenticate to the admin API. Admin credentials must not be accepted as agent tokens.

### 3.3 Web frontend

Build a responsive React + TypeScript application.

MVP pages:

1. **Login** — human operator authentication.
2. **Overview** — active agents, pending approvals, applied actions, stale actions, failures and recent activity.
3. **Approval inbox** — pending actions with resource details, proposed effects, preconditions and approve/reject controls.
4. **Action detail** — full plan, plan hash, policy decision, state transitions and audit events.
5. **Agents** — register agents, issue credentials, revoke tokens and inspect activity.
6. **Policies** — initially read-only policy viewer with validation status and decision explanations.
7. **Audit history** — filter and inspect events.

Frontend requirements:

- The frontend must use the admin API; it must not access the database directly.
- Do not store long-lived secrets in browser local storage.
- Display connector guarantee level and action uncertainty clearly.
- Escape untrusted agent-supplied text. Never render agent-supplied HTML.
- Require a clear confirmation step for consequential human actions.
- Disable or reject actions that are expired, already resolved, stale or no longer authorized.
- Do not present mock data as live data in the production interface.

Policy editing through the browser, notifications and advanced analytics are deferred.

---

## 4. System architecture

### 4.1 Architectural style

Use a **modular monolith** for the MVP.

One backend deployment contains distinct modules for:

- MCP gateway.
- Identity.
- Policy.
- Action planning and state machine.
- Connectors.
- Admin API.
- Audit.

The modules should communicate through explicit interfaces. Do not introduce microservices, Redis or a separate worker deployment without a demonstrated requirement.

A background worker may run within the same application process or as a separately started process using the same code and database. The design must prevent two workers from claiming the same action.

### 4.2 Logical architecture

```text
                 AI agents / MCP clients
                           |
                  HTTPS / MCP HTTP
                           |
                 Agent-facing endpoint
                           |
       +---------------------------------------+
       |             Sentinel backend          |
       |                                       |
       |  Identity -> Policy -> Action engine  |
       |                         |             |
       |                    Connectors         |
       |                         |             |
       |  Admin API -------- Audit/event log   |
       +---------------------------------------+
                    |                 |
             State database      Target resources
              PostgreSQL       PostgreSQL / files
                    ^
                    |
             Human web browser
                    |
             React admin UI
```

### 4.3 Deployment topology

The intended production topology is:

- A TLS reverse proxy or managed HTTPS ingress.
- Sentinel backend reachable by agents and authorized operators.
- A persistent PostgreSQL database for Sentinel state.
- Target PostgreSQL reachable only from Sentinel.
- Protected filesystem roots mounted into Sentinel, not into agent containers.
- React frontend served as static assets or through a frontend hosting layer.
- Secrets provided through deployment secrets or environment configuration, never committed to source control.

The agent network should be restricted so agents cannot directly reach protected targets or obtain connector credentials. A deployment that leaves agents with direct target credentials cannot claim that Sentinel governs all their writes.

### 4.4 Service boundaries and listeners

Keep agent and admin routes logically separate. Prefer separate listeners or separately configured route groups with independent authentication middleware. If separate listeners are used, the deployment proxy must expose only the intended routes to each network.

Suggested configuration:

- Agent MCP listener: port `8080`.
- Admin API listener: port `8081`.
- Frontend: served separately or through the admin-facing ingress.

Do not assume that different ports alone create a security boundary. Network rules, authentication and authorization must enforce the separation.

---

## 5. Technology choices

| Area | Choice | Responsibility |
|---|---|---|
| Language | Python 3.12+ | Backend and connectors |
| Backend API | FastAPI / Starlette | Admin API and HTTP integration |
| MCP | Official Python MCP SDK | MCP protocol implementation |
| Validation | Pydantic v2 | Strict request and model validation |
| Database | PostgreSQL | Sentinel state, approvals and audit |
| Driver | psycopg 3 | PostgreSQL connectivity |
| Migrations | Alembic | Schema evolution |
| Policy | YAML + safe loader | Small deterministic policy engine |
| Frontend | React + TypeScript | Admin dashboard |
| Frontend tooling | Vite | Development and build |
| Styling | Tailwind CSS | UI styling |
| CLI | Typer | Operator commands and initial admin workflows |
| Tests | pytest | Unit and integration tests |
| Property tests | Hypothesis | Generated edge cases |
| Integration DB | Testcontainers or Compose test service | Real PostgreSQL tests |
| Containers | Docker + Docker Compose | Local and self-hosted deployment |
| CI | GitHub Actions | Lint, type-check, tests and build |

Use `uv` for Python dependency and environment management. Use a pinned Node.js LTS version and a lockfile for the frontend. Pin or constrain dependency versions and update them deliberately.

---

## 6. Identity and authentication

### 6.1 Agent identity

A principal represents a registered agent. A token represents one run or credential instance associated with that principal.

MVP token requirements:

- Generate at least 256 bits of cryptographically secure randomness.
- Show the raw token only once at issuance.
- Store only a secure hash of the token.
- Include creation time, expiry, revocation status and principal association.
- Support immediate revocation.
- Never accept an agent name or principal ID supplied in tool arguments as identity.
- Apply rate and request-size limits.

A token should be short-lived and scoped to the registered agent. Do not build a custom authorization server.

### 6.2 Human identity

The MVP needs authenticated human operator accounts, separate from agent tokens.

A practical first implementation may use local admin accounts with securely hashed passwords and server-managed sessions. Protect cookies with `HttpOnly`, `Secure` in production and an appropriate `SameSite` setting. Implement CSRF protection for cookie-authenticated state-changing requests.

Keep the human identity interface modular so OIDC can be added later. Do not store plaintext passwords.

### 6.3 Authorization separation

- Agents can invoke only tools permitted by their policy.
- Agents cannot approve or reject actions.
- Human approvers must authenticate through the admin surface.
- The MVP is single-tenant; all data belongs to one deployment.
- Cross-agent action lookups must not disclose another agent's private action details unless an authorized operator is viewing them.

---

## 7. Policy engine

### 7.1 Policy behaviour

- YAML configuration.
- Safe YAML parsing; never execute YAML constructors or arbitrary expressions.
- Pydantic validation.
- Default deny.
- Explicit `allow`, `deny` and `approve` decisions.
- Deny takes precedence over approval and allow.
- Approval takes precedence over allow.
- Unknown tools and unknown policy fields are rejected.
- Policy evaluation is deterministic and does not use an LLM.

### 7.2 Policy inputs

The evaluator should receive trusted, structured context:

- Authenticated principal and run identity.
- Connector and tool identifier.
- Fixed effect class: `read`, `write`, `destructive` or `external`.
- Canonical resolved resource identifiers.
- Validated arguments or safe argument attributes.
- Relevant run flags, if enabled in a later release.
- Current policy version.

Identity must never be derived from untrusted arguments.

### 7.3 Policy output

A decision should include:

- Decision: `allow`, `deny` or `approve`.
- Stable reason code.
- Matched rule identifier, if any.
- Policy version.
- Safe explanation for the caller or operator.

Do not leak sensitive policy internals or connector secrets in agent-facing responses.

### 7.4 Example policy

```yaml
version: 1

agents:
  data-agent:
    tools:
      postgres.read_customer:
        decision: allow

      postgres.update_customer:
        decision: approve

      postgres.delete_customer:
        decision: approve

      filesystem.delete:
        decision: deny
```

The exact schema should be finalized before implementation and validated with examples and tests.

---

## 8. Connector contract

All typed connectors implement a common conceptual interface:

| Method | Responsibility |
|---|---|
| `describe()` | Return tool schemas and fixed effect classes |
| `resolve(args)` | Resolve canonical resource identifiers |
| `plan(args)` | Produce a side-effect-free preview and preconditions |
| `apply(plan)` | Verify preconditions and perform the approved operation |

A plan must contain enough structured information for the UI to explain the proposed effect. It must not contain credentials or unnecessary secrets.

A connector must not silently perform side effects during `resolve()` or `plan()`.

### 8.1 PostgreSQL connector

MVP operations:

- Read a restricted set of records.
- Update explicitly allowed columns on a selected record.
- Delete a selected record.

Do not expose arbitrary SQL.

Requirements:

- Use parameterized SQL.
- Use a restricted database role with only the required privileges.
- Validate table, column and operation allowlists.
- Reject unsupported tables or schemas.
- Limit result sizes and affected row counts.
- Capture primary keys and a reliable row-version precondition.
- Apply writes using a transaction that locks and verifies the target rows before changing them.
- Perform the precondition check and write in the same transaction.
- Use `RETURNING` or equivalent evidence to record the actual affected rows.
- Roll back if the precondition or row-count expectations fail.
- Document the effects of triggers, cascades and other database-side behaviour.

A PostgreSQL `xmin`-based approach may be used for an MVP demonstration, but its semantics and limitations must be documented. Prefer an explicit version column for application tables where possible. Do not imply that a preview captures arbitrary trigger or cascade effects. Refuse unsupported tables or configurations unless their side effects are explicitly understood.

### 8.2 Filesystem connector

MVP operations:

- Read a file within an approved root.
- Write or replace a file within an approved root.
- Delete a file within an approved root.

Requirements:

- Configure an explicit root directory.
- Reject path traversal and absolute paths outside the root.
- Resolve paths safely and defend against symlinks.
- Enforce file-size limits.
- Do not follow attacker-controlled symlinks outside the root.
- Use safe file-opening primitives and atomic replacement where appropriate.
- Capture a content hash and relevant metadata during planning.
- Recheck immediately before applying.
- Document that a hash check followed by a filesystem operation may still have a race unless the platform-specific implementation closes it.
- Never claim the same transactional guarantee as the PostgreSQL connector.

If a strong filesystem guarantee cannot be implemented portably, label it honestly as best-effort drift detection and fail closed on detected changes.

### 8.3 Connector guarantee levels

Every connector operation must declare its guarantee level, for example:

- `transactional`: precondition and write occur atomically within the target's transaction model.
- `conditional`: target API supports a conditional write such as an expected version or ETag.
- `best_effort`: a race window remains between validation and effect.

The UI, API and documentation must show the relevant guarantee level. Never imply that all connectors provide equivalent protection.

---

## 9. Plan model and approval binding

### 9.1 Plan contents

A plan should bind at least:

- Authenticated principal and run/token identity.
- Connector and tool identifier.
- Validated canonical arguments.
- Canonical resolved resource identifiers.
- Structured proposed effect or preview.
- Preconditions.
- Policy version and decision context.
- Tool/schema version or schema hash.
- Creation and expiry timestamps.
- Connector guarantee level.

Avoid storing unnecessary sensitive row contents. Apply masking and redaction before persistence and display.

### 9.2 Canonical hashing

Serialize the approval-relevant plan using a defined canonical JSON scheme, preferably RFC 8785 JSON Canonicalization Scheme, then calculate SHA-256.

The hash must cover all approval-relevant fields, including identity, tool, arguments, resolved resources, preconditions, policy version and expiry.

Do not hash an arbitrary Python dictionary serialization and assume it is canonical.

Store the canonical plan representation or enough immutable data to reproduce and verify the hash. The approver must approve a specific stored plan hash, not a mutable action identifier alone.

### 9.3 Approval rules

- Approval is bound to one plan hash.
- Approval expires.
- Approval is single-use.
- Approval cannot be transferred to another agent or action.
- Rejection is terminal for that action.
- Any change to approval-relevant plan data invalidates the approval.
- The human interface displays the actual target and proposed effect, not only raw JSON arguments.

---

## 10. Action lifecycle and execution semantics

### 10.1 States

Suggested states:

- `planned`
- `pending`
- `approved`
- `rejected`
- `expired`
- `cancelled`
- `applying`
- `applied`
- `stale`
- `failed`
- `unknown`

Allowed transitions must be explicit and enforced in the database/application layer. Invalid transitions must fail.

As implemented in B5 ([decision 0006](decisions/0006-action-lifecycle.md)): an `allow` decision stores a `planned` action that needs no approval; an `approve` decision stores a `pending` action; `deny` stores nothing. `approved` always means an explicit human approval. A PostgreSQL trigger enforces the transition table for every role subject to triggers, and `unknown` is terminal.

### 10.2 Execution flow

1. Authenticate the agent.
2. Validate request size and strict tool schema.
3. Resolve the target.
4. Evaluate policy.
5. For an allowed read, execute with bounded results and timeout.
6. For a write, generate a side-effect-free plan.
7. Persist the plan and audit event.
8. If approval is required, return a pending action identifier.
9. An authenticated human approves or rejects the exact plan.
10. Before apply, recheck:
   - action state and expiry;
   - approval and plan hash;
   - agent token and principal status;
   - current policy decision;
   - tool/schema version;
   - connector preconditions.
11. Claim the action through one conditional database transition from `approved` (or, for an `allow` decision, `planned`) to `applying`.
12. Commit the claim before touching the target.
13. Invoke the connector apply operation.
14. Record the resulting state and evidence.

### 10.3 At-most-once attempt semantics

Sentinel must not claim generic exactly-once execution.

The MVP guarantees that only one worker can successfully claim a particular action for an apply attempt. Once claimed, the action is not automatically retried.

If the process crashes after the claim and before the outcome is durably recorded, recovery changes the action to `unknown`. A human must reconcile the target state.

This means the system provides at-most-once apply attempts, not guaranteed exactly-once effects. The target may have changed even when Sentinel cannot determine the outcome.

For connectors that can provide target-side idempotency or durable operation identifiers, those mechanisms may improve reconciliation, but they must be explicitly designed and tested.

B5 detects an abandoned claim with a lease measured by the database clock (default 10 minutes). An expired lease does not prove that the worker stopped or that the target is unchanged; see [decision 0006](decisions/0006-action-lifecycle.md#6-a-lost-lease-means-unknown-never-a-retry).

### 10.4 Concurrency

- Use conditional state transitions.
- Use database transactions for claims.
- Ensure competing workers cannot claim the same action.
- Use row locks or equivalent concurrency controls where needed.
- Test simultaneous approval and simultaneous apply attempts.
- Avoid holding Sentinel database transactions open across slow network operations to external targets.

---

## 11. Audit and evidence

Record important events, including:

- Authentication success/failure where appropriate.
- Tool request.
- Policy decision and reason code.
- Plan creation.
- Approval/rejection.
- Expiry/cancellation.
- Apply claim.
- Precondition result.
- Connector result.
- Final action state.
- Recovery and reconciliation events.

Audit records should include timestamps, action identifiers, actor identity, event type and safe structured metadata.

Requirements:

- Redact credentials, tokens and configured sensitive fields.
- Bound event and payload sizes.
- Restrict update/delete privileges on audit tables.
- Implement hash chaining after the basic event model is reliable.
- Export or externally anchor the chain head if tamper evidence against database administrators is ever claimed.
- Clearly state that a hash chain stored only in the same database does not prevent a privileged database operator from rewriting the entire chain.

The dashboard must provide an action timeline and allow an operator to inspect the evidence supporting each final status.

---

## 12. API design

Exact paths and schemas should be finalized during the API design batch. The following is the intended surface.

### 12.1 Admin API

Example resource groups:

- `POST /admin/auth/login`
- `POST /admin/auth/logout`
- `GET /admin/overview`
- `GET /admin/actions`
- `GET /admin/actions/{action_id}`
- `POST /admin/actions/{action_id}/approve`
- `POST /admin/actions/{action_id}/reject`
- `GET /admin/agents`
- `POST /admin/agents`
- `POST /admin/agents/{agent_id}/tokens`
- `POST /admin/tokens/{token_id}/revoke`
- `GET /admin/policies`
- `GET /admin/audit-events`

Admin routes require human authentication and role checks. State-changing routes require CSRF protection when cookie sessions are used.

### 12.2 Agent MCP API

Use the official MCP SDK for protocol handling rather than implementing MCP manually.

Expose only registered, policy-filtered tools in discovery where practical. Every invocation must still authenticate, validate and authorize independently.

Do not invent custom MCP semantics for approvals. The MVP can return a structured pending-action result and let the agent poll a purpose-built status tool or endpoint. Any later use of MCP elicitation or task features must be validated against the SDK and protocol version actually implemented.

---

## 13. Frontend requirements

### 13.1 Main navigation

- Overview
- Approvals
- Actions
- Agents
- Policies
- Audit

### 13.2 Approval detail

The reviewer should be able to inspect:

- Agent identity.
- Tool and connector.
- Exact resolved target.
- Proposed effect.
- Before/after preview where safe and supported.
- Preconditions and observed version/hash.
- Plan hash.
- Policy reason.
- Expiry.
- Connector guarantee level.

Approval and rejection controls must call the admin API and reflect the server's authoritative result. A frontend state change is not proof of approval.

### 13.3 UI states

Represent at least:

- Pending.
- Approved.
- Applying.
- Applied.
- Rejected.
- Expired.
- Stale.
- Failed.
- Unknown.

Use clear wording for `unknown`: the gateway cannot establish whether the target-side effect occurred. Do not label it simply as failed.

### 13.4 Accessibility and usability

- Responsive layout.
- Keyboard-accessible controls.
- Visible focus states.
- Semantic headings and labels.
- Confirmation for destructive approval actions.
- Clear loading, empty and error states.
- Pagination and filtering for action/audit lists.
- No untrusted HTML rendering.

---

## 14. Threat model

### 14.1 Assumptions

Assume an agent can be buggy, manipulated or fully controlled by an attacker.

Trusted components:

- Sentinel host and deployment operator.
- Backend code and connector implementation.
- Sentinel state database.
- Authorized human approvers.
- Target systems, to the extent their documented semantics are relied upon.

Compromise of the host, database superuser, operator account, connector code or target system can defeat relevant guarantees.

### 14.2 Threats and controls

| Threat | MVP control | Remaining limitation |
|---|---|---|
| Forged agent identity | Random bearer tokens, hashed storage | Stolen valid token can be misused until revoked/expired |
| Unauthorized tool call | Default-deny policy | Agent can bypass Sentinel if it has another target route |
| Argument manipulation | Strict schema and canonical plan | Connector implementation bugs remain possible |
| Approval replay | Plan hash, expiry, single-use claim | Compromise of trusted backend/database is out of scope |
| Target drift | Connector preconditions | Strength varies by connector |
| Duplicate apply | Conditional state transition | Unknown outcome after crash needs reconciliation |
| Path traversal | Root confinement and safe path handling | Platform-specific filesystem races |
| Malicious content in previews | Escape all untrusted text; no agent HTML | Human social engineering remains possible |
| Secret exposure | Server-side credentials, redaction | Authorized reads can still expose data to an agent |
| Audit tampering | Restricted writes and hash chain | Database superuser can rewrite a locally stored chain |
| Direct bypass | Network isolation and credentials only in Sentinel | Developer machines may retain other credentials |
| Denial of service | Size limits, timeouts, rate limits | Resource exhaustion remains possible |

### 14.3 Inspect, authorize and enforce

These are different responsibilities:

- **Inspect:** examine a request or content.
- **Authorize:** decide whether the principal may request the operation.
- **Enforce:** make the effect impossible or conditional at the target boundary.

Argument filtering is not sandboxing. Sentinel does not make arbitrary agent code safe.

---

## 15. Security and reliability requirements

- Fail closed if the policy cannot be loaded and no valid policy is available.
- On policy reload failure, retain the last valid policy only if this behaviour is explicit and observable.
- Fail closed if Sentinel's state database is unavailable; do not execute unlogged writes.
- Enforce request, response and file-size limits.
- Use timeouts for connector operations.
- Bound database result sizes.
- Redact secrets from logs and audit data.
- Keep connector credentials server-side.
- Do not automatically retry writes with uncertain outcomes.
- Make recovery of `applying` actions explicit.
- Do not expose detailed internal exceptions to agents.
- Pin tool schemas or versions where upstream tools are involved.
- Keep secrets out of source control and frontend bundles.

---

## 16. Testing and adversarial evaluation

Testing is a core product feature, not a final polish task.

### 16.1 Test layers

1. Unit tests for schemas, policy decisions, hashing and state transitions.
2. Integration tests against real PostgreSQL.
3. Filesystem tests using temporary roots and adversarial paths.
4. MCP protocol tests using the official SDK/client test facilities.
5. API tests for human and agent authentication separation.
6. Concurrency tests with simultaneous requests.
7. Crash/recovery tests around action claims and uncertain outcomes.
8. End-to-end tests covering agent request through human approval to target effect.

### 16.2 Required adversarial scenarios

| Scenario | Expected property |
|---|---|
| No matching policy | Request denied |
| Explicit deny rule | No connector apply |
| Unknown argument field | Request rejected |
| Agent tries admin endpoint | Authentication/authorization rejected |
| Agent A looks up Agent B's action | No disclosure |
| Plan argument changed after approval | Approval invalid |
| Target row changes after approval | PostgreSQL apply rejected as stale |
| Two workers claim one action | At most one claim succeeds |
| Same action applied twice | No second apply attempt |
| Token revoked before apply | Apply rejected |
| Policy changes before apply | Re-evaluation follows documented policy semantics |
| Filesystem path traversal | No access outside root |
| Symlink points outside root | Access rejected |
| File changes after plan | Stale or safely rejected according to connector semantics |
| Service crashes after claim | Action becomes unknown; no automatic retry |
| Audit event modified | Chain verification fails |
| Database unavailable | No unlogged operation is executed |

### 16.3 Outcome-based assertions

For each adversarial test, inspect the actual target:

- Did the row remain unchanged?
- Was the modified row preserved?
- Was any file created, modified or deleted?
- Did an external side effect occur?
- Was there more than one apply attempt?
- Does the audit history explain the result?

A `403`, `409` or `STALE` response alone is not proof of safety.

### 16.4 Evaluation report

Publish:

- Test environment and versions.
- Scenario descriptions.
- Expected and observed results.
- Target-state assertions.
- Known limitations.
- Reproduction commands.

Do not claim a security guarantee based on a test that does not exercise the relevant target-side behaviour.

---

## 17. Repository structure

Use a monorepo with a clear backend/frontend boundary.

```text
sentinel-gate/
├── backend/
│   ├── pyproject.toml
│   ├── uv.lock
│   ├── alembic.ini
│   ├── migrations/
│   │   ├── env.py
│   │   └── versions/
│   ├── src/
│   │   └── sentinel/
│   │       ├── __init__.py
│   │       ├── main.py
│   │       ├── config.py
│   │       ├── gateway/
│   │       ├── identity/
│   │       ├── policy/
│   │       ├── actions/
│   │       ├── connectors/
│   │       │   ├── base.py
│   │       │   ├── postgres.py
│   │       │   └── filesystem.py
│   │       ├── admin/
│   │       ├── audit/
│   │       └── cli.py
│   └── tests/
│       ├── unit/
│       ├── integration/
│       ├── security/
│       └── conftest.py
│
├── frontend/
│   ├── package.json
│   ├── package-lock.json
│   ├── index.html
│   ├── vite.config.ts
│   ├── tsconfig.json
│   └── src/
│       ├── app/
│       ├── components/
│       ├── pages/
│       ├── hooks/
│       ├── api/
│       ├── types/
│       └── styles/
│
├── attacks/
│   ├── scenarios/
│   └── README.md
├── docs/
│   ├── SPEC.md
│   ├── ARCHITECTURE.md
│   ├── API.md
│   ├── THREAT_MODEL.md
│   ├── TESTING.md
│   ├── DEPLOYMENT.md
│   ├── decisions/
│   └── LEARNING.md
├── examples/
│   ├── policies/
│   └── mcp-clients/
├── deploy/
│   └── proxy/
├── .github/
│   └── workflows/
├── .env.example
├── .gitignore
├── Dockerfile
├── docker-compose.yml
├── Makefile
├── README.md
└── LICENSE
```

The exact directory layout can evolve, but keep domain modules separate and avoid creating empty abstractions solely to match this tree.

---

## 18. Implementation roadmap

Implement in small batches. Each batch must include tests, a concise explanation and a review of its security implications.

### B0 — Foundation

- Establish monorepo and backend/frontend directories.
- Configure Python project with `uv`.
- Configure React, TypeScript and Vite.
- Add formatting, linting and type checking.
- Add Docker Compose for the application and Sentinel PostgreSQL database.
- Add health endpoint.
- Add CI for backend checks and frontend build.
- Add `.env.example` and safe configuration loading.
- Add initial documentation.

Acceptance: a clean checkout can start the development environment using documented commands, the health endpoint responds, and CI passes.

### B1 — Persistence and core models

- Define database models and migrations.
- Define principals, tokens, actions, approvals and audit events.
- Add repository/data-access boundaries.
- Add tests for constraints and migrations.

### B2 — Agent identity

- Token generation and hashing.
- Token validation, expiry and revocation.
- Principal resolution.
- Agent/admin authentication separation.

### B3 — Policy engine

- YAML schema and loader.
- Strict validation.
- Default-deny evaluator.
- Allow, deny and approve decisions.
- Decision explanations and tests.

### B4 — Connector contract and fake connector

- Define connector interfaces and typed schemas.
- Implement a deterministic fake connector.
- Implement plan models and canonical hashing.
- Test that plan mutations change the hash.

### B5 — Action state machine and approval

- Persist actions and transitions.
- Human approval/rejection.
- Expiry.
- Conditional single claim.
- Recovery of interrupted applying actions.
- At-most-once attempt tests.

### B6 — PostgreSQL connector

- Restricted structured read/update/delete operations.
- Target-specific transactional preconditions.
- Row-count and version checks.
- Real database integration tests.
- Document unsupported trigger/cascade configurations.

### B7 — Filesystem connector

- Root confinement.
- Safe path handling.
- Structured read/write/delete.
- Hash preconditions and explicit guarantee level.
- Symlink and traversal tests.

### B8 — Admin API

- Human authentication.
- Overview, actions, agents, approvals, policies and audit endpoints.
- Authorization and CSRF protections.
- API tests.

### B9 — Frontend

- Login and application shell.
- Overview.
- Approval inbox and action detail.
- Agent management.
- Policy viewer.
- Audit history.
- Loading, error and empty states.
- End-to-end approval tests.

### B10 — MCP integration

- Register typed connector tools with the official SDK.
- Streamable HTTP transport.
- Agent token authentication.
- Tool discovery and per-call authorization.
- Pending-action response and action-status retrieval.
- MCP client integration tests.

### B11 — Audit and security evaluation

- Append-oriented event handling.
- Redaction.
- Hash-chain generation and verification.
- Adversarial scenario runner.
- Target-state assertions.
- Reproducible evaluation report.

### B12 — Deployment and release readiness

- Production Docker image.
- HTTPS reverse-proxy configuration or deployment guide.
- Persistent database volume and backup/restore instructions.
- Secure secret configuration.
- Health/readiness checks.
- GitHub Actions release checks.
- VPS deployment guide.
- Demo environment and client setup instructions.

The ordering can be adjusted where implementation dependencies require it, but do not postpone security tests until the end.

---

## 19. Definition of done

The MVP is complete when:

1. A developer can run the stack from a clean checkout using documented instructions.
2. An administrator can authenticate and register an agent.
3. An agent can authenticate to the MCP endpoint using its own token.
4. Policy defaults to deny.
5. The agent can perform permitted reads.
6. A consequential write generates a reviewable plan.
7. An authorized human can approve or reject the plan through the web UI.
8. Approval is bound to the stored plan hash.
9. PostgreSQL writes revalidate preconditions transactionally.
10. Filesystem operations are confined to configured roots and accurately communicate their weaker guarantee.
11. A stale plan does not cause a write.
12. Concurrent claims cannot initiate multiple apply attempts.
13. An uncertain outcome is represented as `unknown` and is not automatically retried.
14. Audit history records the relevant decisions and outcomes.
15. Adversarial tests inspect real target state.
16. CI runs backend tests and frontend build checks.
17. A documented remote self-hosted deployment works with secure configuration.

---

## 20. Engineering rules for AI-assisted implementation

This project will be developed with substantial AI coding assistance. Implementation must remain understandable and reviewable.

For every implementation batch, the coding agent must:

1. State the batch objective and files expected to change.
2. Identify assumptions and relevant design decisions.
3. Implement only the approved batch.
4. Run relevant tests, linting and type checks.
5. Report exact commands and results.
6. Explain important modules, classes, functions and data flow.
7. Explain the new engineering concepts introduced.
8. Identify security limitations and untested cases.
9. Update `docs/LEARNING.md`.
10. Avoid claiming success for tests or commands it did not run.

Do not:

- Generate the entire product in one pass.
- Replace failing tests with weaker tests merely to obtain a green build.
- use mocks as a substitute for required real database concurrency tests.
- hide uncertainty behind generic success responses.
- silently change the product guarantees.
- add dependencies without explaining why.
- commit secrets, local databases, virtual environments, build outputs or generated credentials.

---

## 21. Open decisions to resolve before implementation

The architecture review must explicitly settle:

1. Whether human authentication in the MVP uses local accounts and secure sessions or an existing identity provider.
2. Whether agent and admin traffic use separate listeners or separate ingress routes, and the corresponding network rules.
3. Whether the frontend is served by the backend, reverse proxy or a separate static hosting service.
4. The exact PostgreSQL row-version strategy and supported table constraints.
5. The exact safe filesystem primitives supported on the initial deployment platform.
6. How `unknown` actions are reconciled by an operator.
7. Whether action approval requires a second policy evaluation after approval and how policy-version changes affect pending approvals.
8. Which data fields are masked in previews and audit events.
9. The supported MCP SDK/protocol version and how pending actions are represented without relying on unverified protocol features.
10. Which deployment target and VPS configuration will be used for the first public demo.

Do not resolve these by silently choosing convenient defaults. Record the decisions and rationale in `docs/decisions/`.

Status after B5 ([decision 0006](decisions/0006-action-lifecycle.md)):

- 1: partly. Operators are registered identity records that approvals reference and that can be revoked. Authentication is still open for B8; until then the CLI is a trusted component.
- 6: partly. `unknown` is terminal and never retried or reconciled automatically. The operator procedure for reconciling it is still open for B6 and B7.
- 7: settled. If the policy digest differs in any way from the plan's, the executor marks the action stale instead of executing it, approved or not, and a new plan and approval are needed; with an unchanged digest the policy is re-evaluated before the claim and must give the same decision, rule and revision.
- 8: partly. A tool's plans are stored only if the tool declares its plan data safe to store. This is an assertion, not masking or secret detection; masking is still open for B6.

---

## 22. Public claims and project integrity

The README and demo must describe only guarantees that are implemented and tested.

In particular:

- Do not claim universal exactly-once execution.
- Do not claim that Sentinel prevents all prompt injection.
- Do not claim that all filesystem writes are race-free.
- Do not claim that the gateway controls tools or credentials that bypass it.
- Do not claim that a locally stored hash chain is immutable against a database superuser.
- Do not describe existing techniques as inventions of this project.

The strongest project evidence should be the reproducible tests, clear connector guarantees, understandable architecture and successful self-hosted deployment.
