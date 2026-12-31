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

This records *who* approved. It does not prove *that* person approved. There are no passwords
or sessions until B8. Until then the CLI and internal service code are trusted components: the
person who runs `approve-action --operator alice` is taken to be `alice`. Anyone who can run the
CLI already has the backend's database access.

`TrustedOperator` is built only by `operators.load_trusted_operator`, from an identifier given
on a trusted channel. The approval functions refuse anything else. No code path turns an
identifier from an agent into an operator, and an agent's principal is not an operator.
Revocation is immediate: a revoked operator cannot decide, and an approval whose approver is
revoked before the claim no longer authorises execution.

Rejected: keeping free-text `operator_id`. Revocation cannot be enforced on free text.

### 2. Tools must declare their plan data safe to store

`ToolDefinition.plan_data_safe_to_store` is `True`, `False` or absent (`None`). `persist_plan`
raises `SensitiveDataGateError` and stores nothing unless it is exactly `True`. The fake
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
by PostgreSQL. A plan's `created_at` comes from `SELECT now()` immediately before planning, and
`create_action` accepts it only if it is in the past 5 minutes. That window is what planning may
take; a plan held back longer must be made again.

## What this does not protect against

- **Owner and superuser.** `sentinel_migrator` owns the tables and can insert rows or disable the
  trigger; a superuser can also set `session_replication_role = replica`. Neither credential
  reaches the backend. A forged `approved` row still needs an approval row to pass the claim,
  and a rewritten plan fails the creation-record check, but an owner can forge both. The audit
  trigger has the same limit (0001).
- **A compromised backend.** The runtime role can call `decide_action` with any registered
  operator's id, and `claim_action` without the Python revalidation (the database rechecks
  approval, expiry and identity, not policy, tool or target). It is the trusted component until
  B8; agents never reach these functions directly.
- **Exactly-once effects.** At most one apply attempt per action is guaranteed, not that the
  target changed exactly once.
- **Secret storage.** See decision 2.

## Not yet wired

Nothing in the running backend calls the executor: the fake connector cannot apply, and the
agent endpoint is B10. `recover-actions` and `expire-actions` are CLI commands run by an
operator or a scheduler; no background worker exists. The lifecycle is exercised by integration
tests with a test-only connector (`tests/integration/lifecycle_support.py`) that applies a
conditional write to in-memory records.
