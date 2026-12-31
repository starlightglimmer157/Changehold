# Architecture

[SPEC.md](SPEC.md) is authoritative. This page summarises the structure and records what exists.

## Target shape

A modular monolith (SPEC §4): one backend deployment, one PostgreSQL state database and a separate
React admin UI. No microservices, Redis or separate worker service.

```text
AI agents (MCP) ──> agent endpoint ──┐
                                     ├─ Sentinel backend ──> targets (PostgreSQL, files)
Human browser ──> React UI ──> admin API ┘        │
                                          state database (PostgreSQL)
```

| Backend module | Responsibility | Batch |
|---|---|---|
| `config`, `health`, `main` | Settings, liveness, app assembly | **B0 (built)** |
| `db` | State storage: roles, schema, migrations, data access | **B1 (built)** |
| `identity`, `cli` | Agent identity: tokens, authentication, revocation | **B2 (built)**; humans in B8 |
| `policy` | Default-deny evaluation | **B3 (built)** |
| `connectors`, `plans` | Contract, catalogue, fake connector; canonical, hashed plans | **B4 (built)**; real connectors B6, B7 |
| `actions` | Operators, state machine, approval binding, claims, recovery | **B5 (built)** |
| `admin` | Human-facing API | B8 |
| `gateway` | MCP Streamable HTTP | B10 |
| `audit` | Event history and evidence | B11 |

Module directories are created by the batch that fills them. Each adds its routes to the app in
[`create_app`](../backend/src/sentinel/main.py).

## What runs today

```text
Browser ──> Vite dev server :5173 ──/api/health──> FastAPI :8081 /health
                                                       │ pool opened at startup, as sentinel_app
PostgreSQL   host 127.0.0.1:5433 -> container :5432 <──┘
```

- **Backend.** An application factory builds the app from `Settings`, so tests can pass their own.
  At startup it opens the database pool and refuses to start if the database is unreachable or
  its role is privileged. `GET /health` reports liveness only and checks no dependencies.
- **Frontend.** `api/` talks to the backend, `hooks/` holds polling logic, `components/` and
  `pages/` render, `app/` assembles them.
- **Dev proxy.** The browser calls a same-origin `/api` path, so the backend needs no CORS rules.

## Persistence (`sentinel.db`)

| Module | Responsibility |
|---|---|
| `config.py` | Database address (`SENTINEL_DB_*`) and per-identity credentials. Fixed role and schema names |
| `database.py` | `Database`: pool lifecycle (`open`, `close`) and `transaction()` |
| `models.py` | Immutable Pydantic models of stored rows |
| `repositories.py` | Fixed, parameterized SQL per entity. No commits, no business rules |
| `bootstrap.py` | `python -m sentinel.db.bootstrap`: creates roles, the schema and database privileges |
| `migrations/` | Alembic environment and revisions. The only code that changes the schema |

Nothing connects at import time. HTTP routes never run SQL; future domain modules call
repositories inside a `transaction()` block they own:

```python
with database.transaction() as conn:   # BEGIN
    principal = repositories.add_principal(conn, name="data-agent")
    repositories.append_audit_event(conn, event_type="principal.registered", actor_type="system")
# COMMIT on success; ROLLBACK if the block raised
```

### Three database identities

| Identity | Role | Credentials reach | Can do |
|---|---|---|---|
| Bootstrap | `POSTGRES_USER` (superuser) | `db-bootstrap` only | Create roles, set passwords, create the schema |
| Migrator | `sentinel_migrator` | `db-migrate` only | Own the `sentinel` schema; create and alter tables |
| Runtime | `sentinel_app` | The backend only | `SELECT`; `INSERT` on chosen columns; `EXECUTE` on named functions |

The runtime role cannot update, delete, truncate, create objects, or choose identifiers,
timestamps or an action's initial state. Each batch that needs more grants the narrowest
capability in its own migration. B2's revocation is a single-purpose function, not an `UPDATE`
grant (see below). From B5 the runtime role cannot insert actions or approvals directly either
(migration 0003).

### Schema

```text
principals 1──* agent_tokens 1──* actions 1──0..1 approvals *──1 operators
                     │                │
                     └──* audit_events *──┘   (also: operator, system or anonymous actors)
```

- An action's `(token_id, principal_id)` must match one token row, so a token cannot act for
  another agent.
- `actions.plan_hash` is computed by PostgreSQL from the stored plan bytes. An approval
  references `(action_id, plan_hash)`, so it can bind only to the hash actually stored.
- Deletes are restricted everywhere. Audit events reject `UPDATE`, `DELETE` and `TRUNCATE` from
  every role. The runtime role cannot change this. The migrator, as table owner, and a superuser
  can deliberately disable the trigger.

Columns, constraints and the reasoning behind each choice are in
[decisions/0001-persistence-layer.md](decisions/0001-persistence-layer.md).

## Agent identity (`sentinel.identity`)

| Module | Responsibility |
|---|---|
| `tokens.py` | Token format (`sgat_` + 256 random bits), generation with `secrets`, SHA-256 digest |
| `schemas.py` | Validated inputs and results, including `AuthenticatedAgent` |
| `service.py` | Register principals, issue and revoke tokens. One transaction each, audited |
| `authentication.py` | `TokenAuthenticator`: turns a bearer token into `AuthenticatedAgent` or one uniform error |
| `http.py` | `AuthenticatedAgentDep`, a FastAPI dependency returning 401 for every failure |
| `../cli.py` | `python -m sentinel.cli`: the operator interface for the service functions |

Layering: CLI or HTTP route → service or authenticator → repositories → PostgreSQL. Interfaces
never run SQL, and services never see HTTP.

```text
Authorization: Bearer sgat_...
  → format check        malformed: reject, no query
  → SHA-256 digest      the raw token goes no further
  → one indexed lookup  token row + principal status + PostgreSQL now()
  → revoked? principal revoked? expired?  any: reject (audited, rate-limited)
  → AuthenticatedAgent(principal_id, principal_name, token_id)
```

The agent's identity comes only from this path, never from request arguments (SPEC §6.1).
B10 will apply the dependency to the MCP endpoint; no route uses it yet.

**Revocation** goes through `sentinel.revoke_agent_token(uuid)` (migration 0002), a
`SECURITY DEFINER` function owned by the migrator. It can only set `revoked_at = now()` on an
unrevoked token. The runtime role may execute it but still has no `UPDATE` privilege anywhere,
so it cannot un-revoke, backdate or alter any other column.

## Policy (`sentinel.policy`)

| Module | Responsibility |
|---|---|
| `models.py` | Policy schema (format v1), `Policy` (document + SHA-256 digest), `PolicyDecision` |
| `loader.py` | Reads `SENTINEL_POLICY_FILE` with a hardened `SafeLoader` and validates it |
| `evaluator.py` | `evaluate(policy, agent, tool)`: pure, deterministic, default deny |
| `errors.py` | `PolicyFileError`, `PolicySyntaxError`, `PolicyValidationError` |

```text
startup:  SENTINEL_POLICY_FILE → size/UTF-8 check → SafeLoader (no tags, aliases,
          duplicate keys) → strict Pydantic → immutable Policy (revision + digest)
          invalid or missing → backend does not start

request:  bearer token → AuthenticatedAgent (B2) ─┐
          tool name (from the request) ───────────┴→ evaluate() → PolicyDecision
```

- **Identity:** the evaluator takes only B2's `AuthenticatedAgent`, never a name from a request.
- **Precedence:** deny > approve > allow. No matching rule means deny. File order is irrelevant.
- **Wildcards:** `"*"` (every agent or every tool) is accepted only in deny rules, so it can
  never grant access.
- **Lifecycle:** `app.state.policy` is loaded once and never changes. Editing the file has no
  effect until a restart.

No route evaluates policy yet. The planner (B4) and the executor (B5) do; the agent endpoint
(B10) will call them. Details:
[decisions/0003-policy-engine.md](decisions/0003-policy-engine.md).

## Connectors and plans (`sentinel.connectors`, `sentinel.plans`)

| Module | Responsibility |
|---|---|
| `connectors/base.py` | `Connector` (describe, resolve, plan; `apply` raises), `ToolDefinition`, `ToolArguments` |
| `connectors/catalogue.py` | `ToolCatalogue`: fixed set of tools, argument validation |
| `connectors/registry.py` | `build_catalogue(environment)`: the only place connectors are chosen |
| `connectors/fake.py` | In-memory development connector, `best_effort`, never mutates |
| `plans/models.py` | Resources, effects, preconditions, `PlanBody`, `Plan`, seal, verify, load |
| `plans/canonical.py` | Frozen JSON subset and RFC 8785 serialization |
| `plans/planner.py` | `plan_tool_call`: authenticated call → validated, policy-checked, sealed plan |

```text
AuthenticatedAgent (B2) ─┐
tool, arguments ─────────┼→ catalogue.tool → validate_arguments → evaluate (B3)
                         │      deny → PolicyDeniedError, nothing else runs
                         └→ connector.resolve → connector.plan        (read-only)
                              → PlanBody → RFC 8785 bytes → SHA-256 → Plan (hash re-verified)
```

Dependencies point one way: `plans` uses `identity` and `policy` models, `connectors` uses
`plans` models, and `policy` knows only a list of tool names. At startup the backend builds the
catalogue, then loads the policy against it. A rule naming an unknown tool stops startup.

`PlanBody.canonical_bytes()` is the value B5 stores in `actions.plan_canonical`, whose B1
generated column `plan_hash = sha256(plan_canonical)` equals `Plan.plan_hash`.

### Hardening (B4.1)

- `connectors/argument_schema.py` refuses, at registration, any argument model that is not strict
  and closed at every depth.
- Arguments are frozen before `resolve` or `plan` run, so a connector cannot change what is
  hashed.
- A policy cannot require approval for a read tool, and no planner error permits running one.
- `resolve` and `plan` must have no side effects, and a behaviour change needs a
  `schema_version` bump. Both are review rules that code does not enforce.
- Sensitive argument storage is unsolved and must be designed before B6.

See [decisions/0005-connector-hardening.md](decisions/0005-connector-hardening.md), which also
lists what B5 must check.

## Actions (`sentinel.actions`)

| Module | Responsibility |
|---|---|
| `operators.py` | Register and revoke operators; `load_trusted_operator` for trusted callers only |
| `store.py` | `submit_tool_call` and `persist_plan` (sensitive-data gate, then `create_action`); `load_action` with every integrity check |
| `approval.py` | Approve or reject the exact plan hash; cancel |
| `executor.py` | `Executor`: revalidate, claim, apply, finish; recovery and expiry sweeps |
| `models.py`, `errors.py` | `TrustedOperator`, `LoadedAction`, `ExecutionResult`, reason codes; errors with fixed code words |

```text
agent call → plan_tool_call (B4) → gate: tool declares plan data safe to store?
           → create_action (PostgreSQL derives every column from the plan bytes)
                allow → planned            approve → pending ──operator──> approved | rejected
           → Executor.execute: load + verify → revalidate (identity, policy digest, tool,
             arguments, target) → claim_action (commit) → connector.apply → finish_action
                applied | stale | failed | unknown        lease lost → unknown, never retried
```

Migration 0003 adds `operators`, lifecycle and claim columns on `actions`, `approvals.approver_id`,
the `actions_guard` transition trigger, and the `SECURITY DEFINER` functions that are now the
only way the runtime role changes actions and approvals. Nothing in the running backend calls
the executor yet. Details: [decisions/0006-action-lifecycle.md](decisions/0006-action-lifecycle.md).

## Ports

SPEC §4.4 suggests `8080` for the agent MCP listener and `8081` for the admin API. B0 has one
listener on `8081`; `8080` is left free for B10.

## Not yet decided

The open decisions in SPEC §21 remain open and will be recorded in `docs/decisions/` when settled.
These touch existing code without being settled by it:

- **Human authentication (§21.1).** Approvals reference a registered, revocable operator
  record (B5), but nothing authenticates the person; the CLI is trusted until B8. The runtime
  role can also register operators and approve, so a separate approval authority is required
  before B8 or B10 ([0006](decisions/0006-action-lifecycle.md#required-before-b8-and-b10)).
- **Listener separation (§21.2).** The port choice above does not create a security boundary.
- **Frontend delivery (§21.3).** The Vite proxy is for development only.
