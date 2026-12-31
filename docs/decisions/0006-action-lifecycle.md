# 0006: Action lifecycle, approval and controlled execution (B5)

Status: accepted for B5. It settles SPEC §21.7, settles part of §21.1, §21.6 and §21.8, and
implements the B5 list in [0005](0005-connector-hardening.md#required-in-b5). The plan format
(`sentinel.plan/1`) is unchanged.

The code is in `backend/src/sentinel/actions/` and migration
`backend/src/sentinel/db/migrations/versions/0003_action_lifecycle.py`.

## The six decisions

### 1. Operators are identity records, not authentication

`sentinel.operators` holds one row per human approver: a UUID, a unique name
(`^[a-z0-9][a-z0-9_.@-]{0,63}$`) and `revoked_at`. `approvals.approver_id` is a foreign key to
it. `approvals.operator_id` (B1 text) is still filled, with the same UUID as text.

The registry is **not authentication**. It names whom an approval is attributed to. It does not
prove that this person approved, and nothing in B5 establishes a human's identity: there are no
passwords, sessions or signed approvals until B8.

**What the database establishes.** An approval row must reference a registered, unrevoked
operator and the exact stored plan hash, and an action can be decided once. Revocation is
immediate: a revoked operator cannot decide, and an approval whose approver is revoked before
the claim no longer authorises execution.

**What it does not establish.** PostgreSQL does not check who is calling. The CLI, the backend
and any later agent-facing component connect as the same role, `sentinel_app`, and that role can:

- insert operator records (`INSERT (name)` on `sentinel.operators`) and read all of them;
- execute `decide_action`.

So a compromised component running as `sentinel_app` can register an operator of its own and
approve a pending action under that new operator's id. It can equally approve under the id of an
operator that already exists. The foreign key and revocation limit which ids are valid, but not
who chooses one, so **the database does not prove that a human approved an action.** The same
holds for `cancel_action`: an agent is identified there only by a token id, which is not secret.

**Accepted limitation until B8.** B5 trusts the CLI and internal service code to say which
operator is acting. `approve-action --operator alice` is taken at its word, and anyone who can
run the CLI already holds the backend's database access. `TrustedOperator` and
`AuthenticatedAgent` are ordinary models: only `operators.load_trusted_operator` and the token
authenticator are meant to build them, which is a convention and not a control. Code that never
passes an agent-supplied identifier on as an operator is what keeps agents out of the approval
path today, and nothing reachable from an agent calls it yet.

This is a **prerequisite for B8 and B10**, tracked under
[Required before B8 and B10](#required-before-b8-and-b10) below.

Rejected: keeping free-text `operator_id`. Revocation cannot be enforced on free text.

### 2. Tools must declare their plan data safe to store

`ToolDefinition.plan_data_safe_to_store` is `True`, `False` or absent (`None`), and only real
booleans are accepted: `"yes"`, `"true"`, `1` and `"on"` fail validation instead of being read as
`True`. `persist_plan` raises `SensitiveDataGateError` and stores nothing unless it is exactly
`True`. The fake
connector declares `True` for `fake.set_status` and `fake.delete_record`, whose plans hold only
demo data. `fake.read_record` declares nothing; reads are never stored as actions anyway.

**This is an assertion by the tool author.** Sentinel does not detect secrets, encrypt plans or
mask values. A tool that declares `True` and then puts a secret in an argument or precondition
stores it in clear text in `actions.plan_canonical`. B6 and B7 connectors must define their
sensitive-data handling (SPEC §21.8, [0005](0005-connector-hardening.md#not-solved-sensitive-arguments-b6))
before they declare `True`. The flag is not part of the tool fingerprint, so changing it does
not invalidate existing actions.

Rejected: refusing to store any plan until masking is designed. That would block the whole
lifecycle; the per-tool gate blocks only tools nobody has vouched for.

### 3. Any policy change makes an action stale

The executor compares the running policy's SHA-256 digest with the digest recorded in the plan.
If they differ in any way, the action becomes `stale` with reason `policy_changed`, and the
agent must submit a new plan, which needs a new approval if the policy says `approve`. If the
digests match, the executor still re-evaluates and requires the same decision, rule id and
revision.

The check runs when execution is attempted, not when the policy changes. An operator can still
approve a pending action after the policy changed; the executor then marks it stale. Approval
does not consult the policy, since the backend reads the policy file only at startup.

This is deliberately conservative. Editing a comment, or a rule for a different agent, makes
every unexecuted action stale, approved ones included. Deciding which edits are "relevant"
would need a second policy engine, and a mistake would execute a plan approved under rules that
no longer exist.

Rejected: re-evaluating and continuing when the decision is unchanged.

### 4. `allow` is not an approval

| Policy decision | Stored state | `requires_approval` | Executable after |
|---|---|---|---|
| `allow` | `planned` | `false` | revalidation; no approval row |
| `approve` | `pending` | `true` | an explicit human approval of the exact hash |
| `deny` | nothing stored | - | never |

`approved` always means a human approved. PostgreSQL enforces it twice:
`create_action` derives the state from the plan's decision, and the check constraint
`actions_approval_matches_state` forbids `pending`, `approved` or `rejected` without
`requires_approval`, and `planned` with it. `decide_action` accepts only `pending` actions.

### 5. The database is the boundary

Migration 0003 revokes the runtime role's `INSERT` on `actions` and `approvals`. It grants no
`UPDATE` or `DELETE` anywhere. Every change goes through a `SECURITY DEFINER` function owned
by `sentinel_migrator`, with `search_path` pinned to `pg_catalog, pg_temp`, `EXECUTE` revoked
from `PUBLIC` and granted to `sentinel_app` only:

| Function | Does |
|---|---|
| `create_action(plan, hash)` | Checks size (64 KiB), `sha256(plan) = hash`, JSON, format, decision, effect class, field types, connector/tool agreement, `created_at` window, expiry and that the token and principal are live; derives every column from the bytes; audits `action.created` |
| `decide_action(action, hash, operator, decision, seconds)` | Approve or reject a `pending` action whose stored hash equals the given one, by an active operator, once |
| `invalidate_action(action, state, reason)` | `planned`/`pending`/`approved` to `stale` or `expired` (application checks such as policy or target drift) |
| `cancel_action(action, operator, token)` | By an active operator, or by the owning agent's live token |
| `claim_action(action, lease_seconds)` | The single conditional transition to `applying` |
| `finish_action(action, claim, state, reason)` | Records the outcome, only for the current claim holder |
| `recover_abandoned_actions(limit)` | `applying` past its lease to `unknown` |
| `expire_due_actions(limit)` | Unclaimed actions past expiry to `expired` |
| `revoke_operator(operator)` | Sets `revoked_at` once |

`record_action_event` (the audit helper) and the trigger function are not executable by the
runtime role. Invalid input raises SQLSTATE `22023` with a fixed code word such as
`plan_hash_mismatch`; expected outcomes such as `not_pending` are returned. Audit metadata holds
the plan hash, tool, decision, state, reason codes and claim id, never arguments or values.

The `actions_guard` trigger applies to every role that runs triggers, the owner included:

- identity and plan columns (`principal_id`, `token_id`, `connector`, `tool`, `plan_canonical`,
  `created_at`, `expires_at`, `requires_approval`) never change;
- every update must change the state, along one of these transitions:

| From | To |
|---|---|
| `planned` | `applying`, `expired`, `cancelled`, `stale` |
| `pending` | `approved`, `rejected`, `expired`, `cancelled`, `stale` |
| `approved` | `applying`, `expired`, `cancelled`, `stale` |
| `applying` | `applied`, `stale`, `failed`, `unknown` |

  `rejected`, `expired`, `cancelled`, `stale`, `applied`, `failed` and `unknown` are terminal;
- claim columns are written only on the transition to `applying`.

Since the owner can no longer rewrite `plan_canonical`, the B1 test that changed a stored plan
to observe its hash change was replaced by one asserting the change is refused.

**Canonical form is checked in Python, not SQL.** PostgreSQL verifies the hash and parses the
JSON, but its `jsonb` cannot tell whether the bytes are RFC 8785 canonical, and it keeps the last
of duplicate keys. `persist_plan` stores only bytes that `load_plan` accepts, and every load runs
`load_plan` again. A caller with the runtime role that stores non-canonical bytes directly gets
an action that fails `load_action` and is never executed.

**Load-time checks.** `store.load_action` requires the row's bytes to hash to the row's hash,
to load as a canonical plan, to agree with every duplicated column (compared by type and
value, not by model equality), and to match the hash in the append-only `action.created` audit
event. A superuser who rewrites a plan with triggers disabled is detected by the last check.
Any mismatch raises `ActionIntegrityError`, and the executor marks the action `stale`
(`integrity_check_failed`).

### 6. A lost lease means `unknown`, never a retry

A claim sets `claim_id`, `claimed_at` and `lease_expires_at = now() + lease`, all from
PostgreSQL's clock. The lease defaults to 10 minutes and is configurable per `Executor` (1 to
86 400 whole seconds).

`recover_abandoned_actions` moves `applying` actions whose lease has passed to `unknown`
(`lease_expired`). Nothing retries them, and nothing reconciles them automatically:

- No transition leaves `unknown`, so it can never become executable or `applied`.
- `claim_action` accepts only `planned` and `approved`, so no second worker can claim it.
- A late worker's `finish_action` returns `not_claim_holder`. The executor then appends
  `action.outcome_after_recovery` with what that worker observed, as evidence for a human, and
  reports `unknown`.

**An expired lease proves nothing.** The original worker may still be running, and the target
may or may not have changed. `unknown` means exactly that. A worker that finishes after its
lease but before recovery runs still records its outcome, since the action is still
`applying` under its claim.

How an operator reconciles an `unknown` action (SPEC §21.6) is not built: there is no command
to inspect the target or close the action. That needs real connectors (B6, B7).

Rejected: automatic retry, and reconciliation by re-reading the target.

## Execution path

`Executor.execute(action_id)`:

1. **Load** with every integrity check above.
2. **Revalidate**, with no transaction open: plan expiry against the database clock; token and
   principal still live and matching; policy digest, decision, rule and revision; tool present
   with the same connector, fingerprint, schema version, effect class and guarantee; arguments
   re-validated and identical in canonical form; target re-resolved and re-planned, with
   resources, effects and preconditions identical in canonical form. A failure records `stale`
   or `expired` through `invalidate_action` and nothing is applied.
3. **Claim** in one transaction, which rechecks under the row lock: state, plan expiry, for
   `approved` the approval (same action and hash, unexpired, approver not revoked), and the
   agent. Committed before step 4.
4. **Apply** through the connector, with no database transaction open.
5. **Finish**: `ApplyResult` is `applied`; `PreconditionFailedError` is `stale`;
   `ApplyFailedError` and `ApplyUnavailableError` are `failed`; any other exception, or a
   non-`ApplyResult` return, is `unknown`. Connector error text is never recorded.

Steps 2 and 3 are separate. Something can change between them (a token revoked, a record
edited); the claim rechecks the database facts, and the connector must check preconditions
atomically with its write (SPEC §8.3). Revalidation detects drift early; it does not replace
that check.

Approval validity defaults to 1 hour, at most 24, and never beyond the plan's expiry, measured
by PostgreSQL. Every deadline the lifecycle functions compare (plan, approval, agent token, lease)
uses `clock_timestamp()`, the real current time, and not `now()`. `now()` is the start of the
transaction, so after a wait for a row lock it can be earlier than the deadline that has since
passed. An approval's validity and a claim's lease also start from the time they are recorded.
`create_action` and `cancel_action` still use `now()`; they are not on the claim path. A plan's `created_at` comes from `SELECT now()` immediately before planning, and
`create_action` accepts it only if it is in the past 5 minutes. That window is what planning may
take; a plan held back longer must be made again.

## What this does not protect against

- **Owner and superuser.** `sentinel_migrator` owns the tables and can insert rows or disable the
  trigger; a superuser can also set `session_replication_role = replica`. Neither credential
  reaches the backend. A forged `approved` row still needs an approval row to pass the claim,
  and a rewritten plan fails the creation-record check, but an owner can forge both. The audit
  trigger has the same limit (0001).
- **A compromised component running as `sentinel_app`.** It can register its own operator and
  approve any pending action under that operator, or approve as an existing operator (decision
  1). It can also call `claim_action` without the Python revalidation (the database rechecks
  approval, expiry and identity, not policy, tool or target), finish another worker's claim
  using a `claim_id` it reads from `actions`, and append audit events of any type. The backend is
  the trusted component until B8. Agents do not reach these functions today because nothing
  network-reachable calls them, not because the database stops them.
- **Exactly-once effects.** At most one apply attempt per action is guaranteed, not that the
  target changed exactly once.
- **Secret storage.** See decision 2.

## Required before B8 and B10

These are not built in B5 and block any network-reachable approval or agent-facing code:

1. **A separate approval authority, or authenticated approval.** The component that can register
   operators and approve, reject or cancel as an operator must not share a database identity with
   anything an agent can reach. One option is a second database role that alone holds `INSERT` on
   `sentinel.operators` and `EXECUTE` on those functions, removed from `sentinel_app`; the agent
   side of B10 would then be unable to approve, even if it were compromised. B8 must also
   authenticate the human (decision 1, SPEC §21.1) so an approval is evidence of a person.
2. Until then, add **no** HTTP route, MCP tool or other network-reachable code that runs as
   `sentinel_app` and can reach `decide_action`, `cancel_action` or operator registration.

Also open from the B5 audit and not addressed here: the claim lease has no heartbeat or apply
timeout, so a live worker can be marked `unknown`; the runtime role can still append arbitrary
audit events; and `claim_id` is a time-ordered UUID readable by the runtime role.

## Not yet wired

Nothing in the running backend calls the executor: the fake connector cannot apply, and the
agent endpoint is B10. `recover-actions` and `expire-actions` are CLI commands run by an
operator or a scheduler; no background worker exists. The lifecycle is exercised by integration
tests with a test-only connector (`tests/integration/lifecycle_support.py`) that applies a
conditional write to in-memory records.
