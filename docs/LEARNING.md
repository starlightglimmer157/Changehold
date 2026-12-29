# Learning log

Newest batch goes at the top. Each entry covers the concepts, the decisions and what remains weak.

## B1: Persistence layer

Decisions and their reasons are in
[decisions/0001-persistence-layer.md](decisions/0001-persistence-layer.md). This entry explains
the ideas behind them.

### How a write travels

1. A caller opens `with database.transaction() as conn:`. psycopg borrows a pooled connection
   and sends `BEGIN`.
2. A repository function sends fixed SQL with `%s` placeholders. psycopg transmits the values
   separately from the SQL text, so input is never parsed as SQL.
3. PostgreSQL checks constraints and the runtime role's grants, fills in defaults (`uuidv7()`,
   `now()`, `state = 'planned'`, the plan hash) and returns the row (`RETURNING`).
4. psycopg builds a frozen Pydantic model from the row (`class_row`).
5. When the block ends, psycopg sends `COMMIT`. If it raised, psycopg sends `ROLLBACK` and
   re-raises. Either way the connection goes back to the pool clean.

### Concepts

**Connection pool.** Opening a PostgreSQL connection costs a network round trip, authentication
and a server process. A pool keeps a few connections open and lends them out.
`ConnectionPool(open=False)` means creating the object does nothing. `open(wait=True)` connects
and raises if it cannot, which is how startup fails closed.

**Explicit transactions.** Connections use `autocommit=True`, so nothing is grouped into a
transaction by accident. Every transaction is a visible `transaction()` block, and repositories
never commit. Two writes in one block succeed or fail together.

**Least privilege with roles.** In PostgreSQL, a role is a user. The superuser bypasses every
check. Sentinel splits power across three roles, so a bug or a stolen credential in the backend
reaches only `SELECT` and `INSERT`. It cannot reach `DROP`, `UPDATE` or other databases.

**Ownership and grants.** The owner of a table can do anything to it, including granting rights
to others. The migrator owns the schema and its tables. The runtime role holds only what the
migration grants it. Ownership is why the migrator, not the runtime role, runs migrations.

**Column-level grants.** `GRANT INSERT (name) ON principals` lets the runtime role supply `name`
but not `id` or `created_at`. The database therefore assigns trusted values such as identifiers,
timestamps and the initial state, and application code cannot forge them.

**Constraints as the last line of defence.** Foreign keys, unique keys and check constraints run
inside PostgreSQL, for every client, in every transaction. Application checks can be bypassed by
a bug or by another tool; these cannot. The tests run as the owner role so that grants do not
hide a missing constraint.

**Composite foreign keys.** `FOREIGN KEY (token_id, principal_id) REFERENCES agent_tokens (id,
principal_id)` means "this token, and it belongs to this agent". One constraint rules out a whole
class of mix-ups. The approval's `(action_id, plan_hash)` key works the same way.

**Generated columns.** `plan_hash ... GENERATED ALWAYS AS (sha256(plan_canonical))` is
computed by PostgreSQL and cannot be written. The stored hash always matches the stored bytes.

**Hashing tokens.** Store `sha256(token)`, not the token. A database leak then reveals nothing
usable, because nobody can reverse SHA-256 or guess a 256-bit random value. Slow hashes such as
bcrypt exist for human passwords, which have low entropy, and are unnecessary here.

**SCRAM passwords.** Bootstrap computes the SCRAM-SHA-256 verifier on the client and sends only
that, so the plaintext role password never reaches the server or its logs.

**Migrations.** A migration is a versioned, reviewed script that moves the schema from one
revision to the next. Alembic records the current revision in `sentinel.alembic_version`. The
backend never migrates at startup. A schema change should be a deliberate operator action.

**UUIDv7.** These identifiers begin with a timestamp. They are unique without coordination and
roughly ordered by creation time, which keeps B-tree indexes compact.

**Integration tests with Testcontainers.** The tests start a throwaway PostgreSQL 18 container,
so they exercise the real behaviour of grants, triggers and constraints. Mocks would only echo
our own assumptions back.

### What we found while testing

PostgreSQL silently casts a text parameter to `bytea`. A 32-character raw token passed as a
`str` would have passed the 32-byte length check and been stored. `add_agent_token` now rejects
anything that is not a 32-byte `bytes` digest, and a test covers it.

### Limitations

- The backend, migrations and bootstrap share one `.env` on the host. Only Compose separates
  the credentials per process.
- The migrator (as table owner) or a superuser can disable the audit trigger and then alter or
  delete events. The runtime role cannot. Tamper evidence comes with hash chaining in B11, and it
  still requires anchoring outside the database.
- No statement or idle-in-transaction timeouts yet (B5).
- The backend does not check at startup that migrations are applied. Queries against missing
  tables fail with an error.
- Operator identity is unverified text until human accounts exist (B8).

## B0: Foundation

### How a status check travels

1. `useBackendHealth` calls `checkHealth` every 10 seconds.
2. `api/client.ts` fetches `/api/health` with a 5-second timeout.
3. The Vite dev server strips `/api` and forwards the request to the backend.
4. FastAPI runs `health()` and serialises a `HealthResponse`.
5. The frontend checks the body's shape before it shows "connected".

### Concepts

**uv and lockfiles.** `pyproject.toml` states acceptable version ranges. `uv.lock` records exact
versions and hashes. `uv sync --locked` installs those and fails if the two files disagree.
`package-lock.json` and `npm ci` do the same for the frontend.

**`src/` layout.** Code lives in `backend/src/sentinel`. Tests import the installed package, not
whatever happens to be in the current directory, which catches packaging mistakes.

**Application factory.** `create_app(settings)` builds a new app on each call. Tests configure it
directly instead of changing global state.

**pydantic-settings.** Environment variables are parsed into a typed object. A bad value such as
`SENTINEL_ENVIRONMENT=staging` stops startup with an error.

**Fail-closed defaults.** The backend treats an unset environment as `production`, so forgetting a
variable hides `/docs` instead of exposing it. The Compose file is for development and sets
`development` unless `.env` says otherwise. Compose likewise refuses to start without a database password.
The same idea drives the default-deny policy engine in B3.

**Liveness and readiness.** `/health` answers "is the process serving requests?". It says nothing
about the database. A readiness check that does belongs to B12.

**Same-origin proxy and CORS.** Browsers restrict requests to other origins. Proxying `/api` keeps
development same-origin, so the backend grants no cross-origin access.

**Untrusted response data.** TypeScript types vanish at runtime. `checkHealth` therefore accepts
`unknown` and checks the fields. A proxy error page returning 200 will not count as healthy.

**Compose health checks.** `depends_on: service_healthy` delays the backend until `pg_isready`
succeeds. A started container is not necessarily a ready database.

**Named volumes.** `postgres_data` outlives containers. PostgreSQL 18 images expect it mounted at
`/var/lib/postgresql`; older guides show `.../data`.

### Decisions

| Decision | Reason |
|---|---|
| TypeScript 6.0, not 7.x | `typescript-eslint` supports only `<6.1` |
| No CORS middleware | The dev proxy makes it unnecessary |
| Ruff includes `S` rules | Basic security linting at no extra dependency |
| pytest treats warnings as errors | Deprecations surface when they appear |
| ESLint bans `dangerouslySetInnerHTML` | SPEC §3.3 forbids rendering agent HTML |
| GitHub Actions pinned to commit SHAs | A tag can be moved to different code |
| No empty module folders | SPEC §17 advises against them |

### Limitations

- Nothing is authenticated. The only protection is that ports bind to `127.0.0.1`.
- The frontend has no automated tests.
- The only database account is `POSTGRES_USER`, the bootstrap superuser. An application should
  run as a least-privilege role that can use its tables but cannot bypass grants or alter the
  schema. Creating that role is a
  [B1 requirement](ARCHITECTURE.md#requirement-for-b1-separate-database-roles).
- Docker images are pinned by version tag, not by digest.
