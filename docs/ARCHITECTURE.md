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
| persistence models, `migrations/` | State storage | B1 |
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

PostgreSQL   host 127.0.0.1:5433 -> container :5432   (nothing connects to it yet)
```

- **Backend.** An application factory builds the app from `Settings`, so tests can pass their own.
  `GET /health` reports liveness only and checks no dependencies.
- **Frontend.** `api/` talks to the backend, `hooks/` holds polling logic, `components/` and
  `pages/` render, `app/` assembles them.
- **Dev proxy.** The browser calls a same-origin `/api` path, so the backend needs no CORS rules.

## Ports

SPEC §4.4 suggests `8080` for the agent MCP listener and `8081` for the admin API. B0 has one
listener on `8081`; `8080` is left free for B10.

## Requirement for B1: separate database roles

`POSTGRES_USER` is the bootstrap account that the PostgreSQL image creates, and it is a superuser.
A superuser bypasses privilege checks, so the backend must not connect as this account. B1 must:

- Keep the bootstrap account for provisioning only.
- Give the backend its own non-superuser role with only the privileges it needs at runtime.
- Run migrations under a role separate from the runtime role, so the backend cannot alter the schema.
- Keep runtime credentials separate from the bootstrap password.
- Test that the runtime role is refused operations outside its grants.

The audit restrictions in SPEC §11 depend on this. B6 needs its own restricted role for the target
database (SPEC §8.1).

## Not yet decided

The open decisions in SPEC §21 remain open and will be recorded in `docs/decisions/` when settled.
Two touch B0 without being settled by it:

- **Listener separation (§21.2).** The port choice above does not create a security boundary.
- **Frontend delivery (§21.3).** The Vite proxy is for development only.
