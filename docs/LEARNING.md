# Learning log

Newest batch goes at the top. Each entry covers the concepts, the decisions and what remains weak.

## B5: Action lifecycle and approval

Decisions: [decisions/0006-action-lifecycle.md](decisions/0006-action-lifecycle.md).

### How an action travels

1. The planner (B4) builds a plan. Before anything is stored, the tool must have declared its
   plan data safe to store.
2. PostgreSQL's `create_action` checks the bytes against the hash, reads every column out of the
   plan itself, and stores `planned` (policy said `allow`) or `pending` (policy said `approve`).
3. For `pending`, an operator runs `show-action`, reads the plan, and approves that exact hash.
4. The executor reloads the plan, checks it again against the world as it is now, claims the
   action in one committed transaction, calls the connector, and records one outcome.

### Concepts

**Approve the bytes, not the id.** An action id names a row; the row could in principle change.
The approval names the hash of the exact bytes the operator read, and the database refuses an
approval whose hash differs.

**Derive, don't trust.** The runtime used to insert `tool`, `token_id` and the plan as separate
values, which could disagree. Now it passes only the plan bytes and their hash, and PostgreSQL
extracts the columns itself.

**Functions instead of grants.** `UPDATE` on a table lets a role write any value to any row. A
`SECURITY DEFINER` function does one specific thing with checks built in. Pinning `search_path`
stops a caller from substituting their own `now()` or `sha256()`.

**State machines in the database.** A trigger rejects any update that is not on the transition
list, even from the table owner. Code bugs cannot skip `pending` → `approved`.

**Check, then claim, then act.** Checking and claiming are separate steps, so the claim
rechecks what the database can (approval, expiry, revocation) while holding the row lock. The
transaction commits before the connector runs, so a slow target never holds a lock.

**Leases detect silence, not death.** A worker that stops reporting may still be working. When
the lease passes, the action becomes `unknown`, and nothing retries it, because a retry could
apply the change twice.

**`approved` means a human.** An `allow` decision never pretends to be an approval; it has its
own state, `planned`, and no approval row.

### What we found while testing

- Under concurrent claims, exactly one of many workers wins; the others see `not_claimable`.
- A worker whose lease was recovered still reports its outcome. That report is kept in the audit
  trail as evidence but cannot change `unknown`.
- With 0003 in place, the table owner can no longer rewrite a stored plan. A B1 test that did so
  to show the hash changing now asserts the rewrite is refused.

### Limitations

- Operators are records, not logins. Whoever runs the CLI is trusted to be who they say (B8).
- The "safe to store" flag is the tool author's word. Nothing detects or masks secrets (B6).
- Any policy edit makes every unexecuted action stale.
- Nothing calls the executor in the running backend, and `unknown` actions have no
  reconciliation tooling.

## B4.1: Hardening connectors and plans

Decisions: [decisions/0005-connector-hardening.md](decisions/0005-connector-hardening.md).

A review of B4 found rules that were stated but not enforced.

**Configuration does not inherit.** `strict=True` on an outer Pydantic model says nothing about
a model nested inside it. A rule that must hold everywhere has to be checked everywhere, which
here means walking the whole compiled schema once, at registration.

**Allowlists fail closed.** The walk lists what is accepted, not what is banned. Something
nobody thought of is refused.

**An error is not an answer.** "Cannot plan this read" must never read as "so just run it".
Permission comes only from a positive `allow`.

**Check, then freeze, then hand out.** A frozen model can still hold a mutable list. Taking an
immutable snapshot before calling connector code means the hash covers what was validated.

**Error messages are output.** A rejected key name is attacker-controlled text. Repeating it can
forge log lines or leak a secret pasted in the wrong place.

**Golden vectors.** A test that compares the code with itself passes after any format change.
Hand-written expected bytes are what catch a change that would strand stored data.

## B4: Connectors and plans

Decisions: [decisions/0004-connectors-and-plans.md](decisions/0004-connectors-and-plans.md).

### How a tool call becomes a plan

1. B2 authentication produces the `AuthenticatedAgent`.
2. The catalogue finds the tool, for example `fake.set_status`. Unknown names stop here.
3. The tool's strict schema validates the arguments.
4. B3 evaluates the policy. Deny stops here, and the connector is never consulted.
5. The connector **resolves** what the call refers to (`fake.record` `rec-0001`, on system
   `fake:demo`), then **plans** the change: status `open` → `closed`, provided the version is
   still 3 and the status is still `open`.
6. Everything is put into a `PlanBody`, serialized with RFC 8785 and hashed with SHA-256.
   Constructing the `Plan` recomputes the hash.

Nothing is executed. `apply()` raises in B4.

### Concepts

**Resolve, plan, apply.** Separating "what does this refer to?", "what would change?" and
"do it" lets a human review the middle step with nothing yet changed. Only the last step has
side effects, and it comes after approval (B5).

**Effect-bound plans.** Approving "`fake.set_status` with these arguments" is not the same as
approving "record rec-0001's status goes from open to closed". The second names the resolved
resource and the observed state. If the record changed in the meantime, the preconditions no
longer match, and an honest connector refuses to apply.

**Canonicalization.** The same JSON can be written in many byte sequences: key order, spacing,
`1e2` versus `100`, `é` versus `\u00e9`. A hash covers bytes, so two parties must agree on one
form. RFC 8785 (JCS) defines it: sorted keys by UTF-16 code units, no whitespace, one number
format, minimal escaping and UTF-8. `json.dumps(sort_keys=True)` is close but sorts and escapes
differently.

**Why no floats.** Floating-point values have several textual forms and rounding pitfalls.
Plans use integers (within the range every JSON reader handles exactly) and strings for
anything decimal.

**Hash, not signature.** SHA-256 detects any change to the bytes, but anyone can compute it. It
links an approval to one exact plan. It does not prove who wrote the plan and does not hide it.

**Preconditions are promises to check.** Recording "version was 3" changes nothing by itself.
Safety comes when the connector re-checks it, ideally in the same atomic operation as the
write. Databases can do that (`UPDATE ... WHERE version = 3`); plain filesystems generally
cannot. That is why each tool declares a guarantee level.

**Deep immutability.** A frozen object whose fields are lists or dicts is not frozen: the
containers can still change. Plans use tuples and a read-only mapping all the way down.

### What we found while testing

- Lone surrogates in object *keys* reached the RFC 8785 library and raised a raw
  `UnicodeEncodeError`. Keys are now validated like values.
- The connector's invalid-plan error reported only `(plan)`. It now includes the validation
  messages (never the values), so a connector author can see what was wrong.

### Limitations

- Only the fake connector exists, and only in development.
- Plans are not stored yet (B5).

## B3: Policy engine

Decisions: [decisions/0003-policy-engine.md](decisions/0003-policy-engine.md). Example:
[examples/policies/sample.yaml](../examples/policies/sample.yaml).

### How a decision is made

1. At startup, the backend reads `SENTINEL_POLICY_FILE`, parses it safely and validates it into
   an immutable `Policy`. If anything is wrong, it does not start.
2. A future request is authenticated by B2, producing `AuthenticatedAgent`.
3. `evaluate(policy, agent, "postgres.update_customer")` finds every rule naming that agent (or
   `"*"`) and that tool (or `"*"`).
4. No match: deny. Otherwise deny beats approve, which beats allow.
5. The `PolicyDecision` names the rule, the policy revision and the file's SHA-256, so the
   decision can be traced and reproduced later.

### Concepts

**Default deny.** Anything not explicitly permitted is refused. A forgotten rule therefore
fails safe, blocking an action instead of allowing it. The opposite (default allow) turns every
omission into a hole.

**Deny overrides.** If one rule allows and another denies, deny wins. A broad prohibition such
as "nobody deletes files" stays true however many allow rules are added later.

**Approve is not allow.** `approve` means "a human must look at the exact plan first" (B5).
Treating it as `allow` would silently remove the human from the loop.

**Pure functions.** `evaluate` uses only its arguments and touches nothing outside itself. It
cannot be affected by a slow database, a changed file or the time of day, and it is trivial to
test thoroughly. The tests compare it against thousands of randomly generated policies.

**Safe YAML.** Full YAML can build arbitrary Python objects (`!!python/object/apply:os.system`).
`yaml.safe_load` cannot. The loader also rejects aliases, which allow exponential expansion and
hide what a rule says, and duplicate keys, which PyYAML would otherwise resolve silently in
favour of the last one.

**Strict validation.** YAML guesses types: `yes` is a boolean, `1.0` a float, `2026-12-30` a
date. Pydantic's strict mode refuses to convert these into the expected type. A policy must say
exactly what it means.

**Content digests.** A revision label is chosen by a person and can be left unchanged by
mistake. The SHA-256 of the file's bytes cannot. Recording both answers "which policy made this
decision?" reliably.

**Fail closed at startup.** If the policy cannot be loaded, the backend does not run at all. A
running service with no valid policy would have to guess, and guessing is how access control
fails.

### What we found while testing

- Pydantic's `frozen=True` stopped fields from being reassigned but not lists from being
  changed in place: `rules[0].agents.append("other")` worked. Lists are now stored as tuples.
- On Windows, opening a directory raises "permission denied", which hid the real problem. The
  loader now reports "not a regular file".

### Limitations

- No argument, resource or effect-class conditions yet (B4).
- Rules naming tools that do not exist are rejected only once connectors provide a tool
  catalogue (B4).
- Policy changes need a restart.

## B2: Agent identity and tokens

Decisions: [decisions/0002-agent-tokens.md](decisions/0002-agent-tokens.md).

### How an agent request is authenticated

1. The agent sends `Authorization: Bearer sgat_...`.
2. `require_agent` extracts the token, and `TokenAuthenticator` checks its exact format. Junk is
   rejected before any database work.
3. The token is hashed with SHA-256. From here on, only the digest is used.
4. One query finds the token by digest and joins its principal. PostgreSQL also returns its own
   `now()`.
5. If the token or its principal is revoked, or the token has expired, the request is rejected.
   Every failure produces the same `401 Not authenticated`.
6. Otherwise the route receives `AuthenticatedAgent(principal_id, principal_name, token_id)`.

### Concepts

**Principal.** The registered agent itself: a stable identity with a name that policy files
refer to (B3). A principal can hold several tokens, for example one per run.

**Bearer token.** A credential that works for whoever holds ("bears") it. There is no signature
or key to prove possession, so it must be treated like a password: sent only over TLS, never
logged, short-lived and revocable.

**Entropy.** 32 random bytes from the operating system's CSPRNG (`secrets`) give 2^256
possibilities, so guessing a valid token is not feasible. Python's `random` module is
predictable and must never generate credentials.

**Why store only a hash.** The database must be able to recognise a token, not reproduce it.
Storing `SHA-256(token)` means a database dump, backup or SQL injection exposes nothing that
could be used to log in. Comparison works by hashing the presented token and looking up the
digest.

**Fast hash versus password hash.** bcrypt and Argon2 are deliberately slow, because human
passwords can be guessed and slowness limits guessing. A 256-bit random token cannot be
guessed, so a fast hash is enough. It also lets the database use an index to find the token.

**Timing and lookups.** A database index compares bytes in a way that can leak timing. Here it
compares *digests*, which an attacker cannot choose, because producing a chosen digest would
mean breaking SHA-256. Timing therefore reveals nothing useful. This argument depends on high
entropy and would fail for short or guessable secrets.

**Uniform failure.** "Unknown", "expired" and "revoked" all give the caller the same answer.
Distinct answers would tell an attacker which stolen tokens were once valid. The real reason is
logged for operators.

**Expiry from one clock.** Expiry is calculated and checked with PostgreSQL's `now()`, never the
application's clock. If both clocks were used, skew between machines could make a token expire
early or late.

**SECURITY DEFINER functions.** A function marked `SECURITY DEFINER` runs with its owner's
privileges. It is the database's way to grant a role one specific, pre-written operation instead
of a broad privilege. Revocation uses one, so the runtime role can revoke but cannot un-revoke.
Such functions must pin `search_path`, or a caller could plant look-alike objects that the
function would resolve with the owner's rights.

**Idempotent revocation.** Revoking an already-revoked token succeeds, changes nothing and
reports that. Retrying after a network error is therefore safe.

**Audit without amplification.** If every bad request wrote an audit row, an attacker could fill
the database by sending junk. Only rejections of *known* tokens are audited, and only once per
token per minute. Unknown and malformed tokens are only logged.

### What we found while testing

Alembic ran each revision in its own transaction. A `downgrade base` that `0001` refused had
already undone `0002`, leaving the schema half-downgraded. Each Alembic command now runs as one
transaction, so a refused downgrade changes nothing.

### Limitations

- Issuance works only through the CLI, using the runtime role. Anyone who can run commands in
  the backend container can issue tokens. B8 adds an authenticated admin API.
- Administrative audit events use the `system` actor; the human operator is not yet recorded.
- There is no command to revoke a principal (B8). Revoked principals are handled correctly once
  revoked.
- The rejection rate limit is per process and resets on restart.
- Request rate limits and size limits for agents (SPEC §6.1) arrive with the agent endpoint in
  B10.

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
