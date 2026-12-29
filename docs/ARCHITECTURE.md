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
| `identity` | Agent and human identity | B2, B8 |
| `policy` | Default-deny evaluation | B3 |
| `connectors` | Resolve, plan, apply | B4, B6, B7 |
| `actions` | State machine, approval binding, claims | B5 |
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
| Runtime | `sentinel_app` | The backend only | `SELECT`; `INSERT` on chosen columns; nothing else |

The runtime role cannot update, delete, truncate, create objects, or choose identifiers,
timestamps or an action's initial state. Each batch that needs more (for example token
revocation in B2) grants the specific columns in its migration.

### Schema

```text
principals 1──* agent_tokens 1──* actions 1──0..1 approvals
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

## Ports

SPEC §4.4 suggests `8080` for the agent MCP listener and `8081` for the admin API. B0 has one
listener on `8081`; `8080` is left free for B10.

## Not yet decided

The open decisions in SPEC §21 remain open and will be recorded in `docs/decisions/` when settled.
These touch existing code without being settled by it:

- **Human authentication (§21.1).** Approvals and audit events store the operator as bounded
  text until B8 defines human accounts.
- **Listener separation (§21.2).** The port choice above does not create a security boundary.
- **Frontend delivery (§21.3).** The Vite proxy is for development only.
