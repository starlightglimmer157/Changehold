# Sentinel Gate

A self-hosted change-control platform for AI agents. The goal: review the change, control the
execution, verify the outcome. See [docs/SPEC.md](docs/SPEC.md) for the full specification.

> **Status: B5 (action lifecycle).** Agents can be registered and issued revocable, expiring
> bearer tokens from the command line. The backend can authenticate them, evaluate a
> default-deny YAML policy, turn a permitted tool call into a hashed plan, store it as an
> action, and let a registered operator approve or reject that exact plan from the command line.
> An executor can revalidate, claim and apply an action at most once, but only a test connector
> can apply anything: the development fake connector refuses, and there is no real connector,
> MCP endpoint or human login. Operators are identity records, not authenticated users.
> Sentinel Gate currently protects nothing. Do not expose it to a network.

## Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| [uv](https://docs.astral.sh/uv/getting-started/installation/) | 0.14.x | Backend (uv installs Python 3.12 if missing) |
| [Node.js](https://nodejs.org/) | 24 LTS | Frontend |
| [Docker](https://docs.docker.com/get-docker/) with Compose v2 | recent | PostgreSQL and the containerised backend |

## Setup

Commands below are PowerShell. On macOS or Linux, use `cp` in place of `Copy-Item`.

```powershell
Copy-Item .env.example .env   # then fill in the three passwords in .env

cd backend
uv sync --locked
cd ..\frontend
npm ci
cd ..
```

`.env` needs three different passwords: `POSTGRES_PASSWORD`, `SENTINEL_DB_MIGRATOR_PASSWORD` and
`SENTINEL_DB_APP_PASSWORD`. Generate each with
`python -c "import secrets; print(secrets.token_urlsafe(32))"`.

## Run with Docker Compose

The first time, and after pulling a new migration, set up the database. Each step runs as a
different database identity ([why](docs/ARCHITECTURE.md#three-database-identities)):

```powershell
docker compose up -d --wait postgres
docker compose run --rm db-bootstrap    # roles and schema (bootstrap superuser); safe to re-run
docker compose run --rm db-migrate      # tables (migrator role): alembic upgrade head
```

Then start the backend, which connects as the runtime role:

```powershell
docker compose up -d --build --wait
curl.exe http://127.0.0.1:8081/health   # {"status":"ok","service":"sentinel-gate"}
docker compose logs -f backend
docker compose down                     # keeps the database volume
```

The backend refuses to start until `db-bootstrap` has run. Migrations never run automatically.

Both ports are published on `127.0.0.1` only: the backend on 8081 and PostgreSQL on 5433 (5432
inside the container). Change them with `SENTINEL_API_PORT` and `POSTGRES_PORT`. If you change the
backend port, update `SENTINEL_BACKEND_URL` too. The backend reloads when files in `backend/src`
change. Run `docker compose up --build` again after changing dependencies.

A variable already set in your shell overrides the value in `.env`. If Compose uses an unexpected
port, check `Get-ChildItem Env:POSTGRES_*, Env:SENTINEL_*`, then remove the stale variable or open
a new terminal.

PostgreSQL applies `POSTGRES_PASSWORD` only when it first creates the volume. Changing
`SENTINEL_DB_*_PASSWORD` later is fine: run `db-bootstrap` again to apply the new values.
`docker compose down --volumes` deletes the volume **and all data in it**.

### Upgrading an existing B0 setup

Add `SENTINEL_DB_MIGRATOR_PASSWORD`, `SENTINEL_DB_APP_PASSWORD`, `SENTINEL_DB_HOST`,
`SENTINEL_DB_PORT`, `SENTINEL_DB_NAME` and, from B3, `SENTINEL_POLICY_FILE` to your `.env` (see
`.env.example`). Then run the three
setup commands above and `docker compose up -d --build --wait`. Your volume and its
`POSTGRES_USER` stay as they are.

Migration 0003 (B5) refuses to run if `sentinel.actions` or `sentinel.approvals` has rows. No
earlier batch creates any, so this only matters if you inserted some by hand.

## Run locally

Start PostgreSQL and set up the database with Compose as above. Then run the backend on the host
(stop the Compose backend first, as both use port 8081):

```powershell
cd backend
# Use a forward slash: uv reads the backslash in ..\.env as an escape character.
uv run --env-file ../.env uvicorn --factory sentinel.main:create_app --reload --port 8081
```

Migrations can also run from the host, as the migrator role:

```powershell
uv run --env-file ../.env alembic upgrade head      # apply
uv run --env-file ../.env alembic current           # show the applied revision
uv run alembic upgrade head --sql                   # print the SQL without connecting
uv run --env-file ../.env alembic downgrade base    # drop the tables; refused if any has rows
```

On the host, one `.env` holds both role passwords. In Compose, each container receives only its
own.

Frontend, in a second terminal:

```powershell
cd frontend
npm run dev
```

Open <http://localhost:5173>. The header shows whether the backend is reachable. The frontend also
runs without the backend and then reports it as unreachable.

The dev server forwards `/api/*` to `SENTINEL_BACKEND_URL` (default `http://127.0.0.1:8081`).

## Agents and tokens

Register an agent and issue it a token from the backend container (or from `backend/` with
`uv run --env-file ../.env python -m sentinel.cli ...`):

```powershell
docker compose exec backend python -m sentinel.cli register-principal data-agent
docker compose exec backend python -m sentinel.cli issue-token data-agent --lifetime-hours 24
docker compose exec backend python -m sentinel.cli revoke-token <token_id>
```

`issue-token` prints the token **once**, alone on the last line of standard output, so it can be
piped into a secret store. Sentinel keeps only its SHA-256 hash and cannot show it again. If it
is lost, issue a new one and revoke the old one. Tokens last 24 hours by default; the allowed
range is 5 minutes to 7 days. Revocation takes effect on the next request.

There is deliberately no HTTP endpoint for these commands until human login exists (B8). See
[decisions/0002-agent-tokens.md](docs/decisions/0002-agent-tokens.md).

## Operators and actions

Operators are the humans who approve actions. Register them, review an action, and decide on
the exact plan you read:

```powershell
docker compose exec backend python -m sentinel.cli register-operator alice
docker compose exec backend python -m sentinel.cli show-action <action_id>
docker compose exec backend python -m sentinel.cli approve-action <action_id> <plan_hash> --operator alice
docker compose exec backend python -m sentinel.cli reject-action <action_id> <plan_hash> --operator alice
docker compose exec backend python -m sentinel.cli cancel-action <action_id> --operator alice
docker compose exec backend python -m sentinel.cli revoke-operator <operator_id>
```

`show-action` verifies the stored plan before printing it, with its `plan_hash`. An approval
names that hash and is refused if it differs. Approvals last 60 minutes by default
(`--valid-minutes`, 1 to 1440) and never outlive the plan. After any change to the policy file,
every action planned under the old file becomes stale when execution is attempted, even if it
was approved; the agent must plan again.

**An operator is an identity record, not a login.** Until B8 adds authentication, the CLI is
trusted: anyone who can run it can act as any operator, as they already hold the backend's
database credentials.

Two maintenance commands mark actions whose time has passed. Run them periodically; nothing
runs them automatically yet:

```powershell
docker compose exec backend python -m sentinel.cli expire-actions    # unclaimed and past expiry
docker compose exec backend python -m sentinel.cli recover-actions   # applying, lease (10 min) passed
```

`recover-actions` marks such actions `unknown`. They are never retried: the change may or may
not have happened, and a human must check the target. Rationale:
[decisions/0006-action-lifecycle.md](docs/decisions/0006-action-lifecycle.md).

## Policy

The backend needs a policy file and refuses to start without a valid one. By default it uses
[examples/policies/sample.yaml](examples/policies/sample.yaml), whose comments explain the format.

To use your own, set `SENTINEL_POLICY_HOST_FILE` (for Compose) and `SENTINEL_POLICY_FILE` (for
host runs) in `.env`. Check a file before applying it, then restart:

```powershell
docker compose exec backend python -m sentinel.cli check-policy /etc/sentinel/policy.yaml
docker compose restart backend          # the policy is read only at startup
```

`check-policy` applies the same checks as startup, against one environment's tools. The backend
container already sets `SENTINEL_ENVIRONMENT`. Elsewhere, add `--environment development`, or it
checks against `production`. A policy also cannot require `approve` for a read-only tool.

Rules name agents and tools exactly. Anything not matched is denied, and deny beats approve,
which beats allow. Rationale: [decisions/0003-policy-engine.md](docs/decisions/0003-policy-engine.md).

Rules may name only tools the backend's connectors offer, or the backend refuses to start. In
`development` that is the fake connector's `fake.read_record`, `fake.set_status` and
`fake.delete_record`. In `production` no connector exists yet, so only a policy with no tool
names (for example `rules: []`) loads. Connectors and plans are described in
[decisions/0004-connectors-and-plans.md](docs/decisions/0004-connectors-and-plans.md).

## Configuration

[.env.example](.env.example) documents every variable. The backend reads `SENTINEL_*` variables
from its environment; it does not load `.env` by itself, hence `--env-file` above. The backend
defaults to `production`, which disables `/docs`. Docker Compose is a development setup and
defaults to `development`.

## Checks

```powershell
# in backend/
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest                          # needs Docker for the integration tests
uv run pytest -m "not integration"     # unit tests only, no Docker

# in frontend/
npm run format:check
npm run lint
npm run typecheck
npm run build

# in the repository root
docker compose config --quiet
```

Integration tests start their own PostgreSQL 18 container through Testcontainers, with data on
tmpfs. They never touch the development database, its volume or your `.env`; the test setup
clears every `SENTINEL_*` variable first.

`uv run ruff format .` and `npm run format` apply formatting. CI runs these checks, then runs the
Compose setup steps and confirms the backend connects as `sentinel_app`; see
[.github/workflows/ci.yml](.github/workflows/ci.yml).

## Documentation

- [Specification](docs/SPEC.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Learning log](docs/LEARNING.md)
- [Decision records](docs/decisions/)
