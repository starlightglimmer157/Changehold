# 0005: Connector and plan hardening (B4.1)

Status: accepted for B4.1. It tightens [0003](0003-policy-engine.md) and
[0004](0004-connectors-and-plans.md) after a review of B4. The plan format is unchanged.

## What changed

| Area | Rule |
|---|---|
| Argument models | Checked at every depth when a tool is registered |
| `approve` on read tools | Rejected when the policy loads |
| `check-policy` | Checks against an environment's tool catalogue, like startup |
| Arguments | Checked and frozen before any connector code runs |
| Validation errors | Never repeat caller-chosen keys; at most 10 are listed |

### Argument models

`ToolArguments` sets `strict=True` and `extra="forbid"`, but Pydantic does not pass either to
nested models, and a single field can switch strictness off. `connectors/argument_schema.py`
walks the compiled core schema and accepts only:

- `str`, `int`, `bool`, `None` and `Literal`;
- lists, tuples, `str`-keyed objects and unions of accepted types;
- nested models that are themselves strict and closed;
- "after" validators.

Everything else is refused at registration, including `Any`, lax fields, "before", "wrap" and
"plain" validators, whitespace or case rewriting, aliases, excluded or computed fields, custom
serializers, root models and dataclasses. The check is an allowlist, so a new Pydantic node type
fails closed and stops registration instead of being trusted.

### Reads cannot need approval

Reads run directly (SPEC §10.2) and have no approval flow. A policy with an `approve` rule
naming a read tool does not load. As a second guard, `plan_tool_call` raises
`ApprovalUnsupportedError`, a kind of `PolicyDeniedError`, if such a decision ever reaches it.

**No error from the planner permits running a read.** `NotPlannableError` only means "this is
not planned". A caller may run a read only when `evaluate` itself returns `allow`.

This changes what policies are accepted. A policy that had such a rule now stops the backend at
startup; change the rule to `allow` or `deny`.

### `check-policy`

It takes `--environment development|production`. Without it, it uses `SENTINEL_ENVIRONMENT`,
and `production` if that is unset, exactly as the backend does. A file that names development
tools therefore fails on a shell with no environment set.

## Behaviour changes require a `schema_version` bump

A tool's fingerprint covers its name, `schema_version`, effect class, guarantee and argument JSON
Schema. **It does not cover behaviour.** Changing a validator, `resolve`, `plan` or `apply`
leaves the fingerprint the same.

So any change to what a tool does, or to how its arguments are interpreted, must increase
`schema_version` in the same commit. Plans made before the change then fail B5's fingerprint
check. Nothing enforces this automatically; it is a review rule.

## `resolve` and `plan` must have no side effects

This is a contract on every connector. Both may read the target; neither may write, create,
lock beyond the read, call anything that changes state, or consume a one-time value. A denied or
rejected request must leave the target exactly as it was.

Nothing in Python enforces it. B6 should run both in a read-only transaction under a role with
no write privilege, and B6 and B7 must test it by inspecting the real target afterwards.

## The plan format is pinned

`tests/unit/test_plan_integrity.py` holds hand-written canonical bytes and their hash. `PlanBody`
embeds `AuthenticatedAgent` (B2) and `PolicyDecision` (B3), so a change to either of those
classes changes the plan format too. If the golden test fails, stored plans may no longer load:
introduce a new format identifier and keep the old one readable. Do not edit the expected bytes.

## Not solved: sensitive arguments (B6)

Plans store arguments as they were sent. `FieldChange.redacted` hides values in a preview only.
A secret in an argument, or in a `field_equals` precondition, is stored in clear text, and SPEC
§9.1 asks for masking before persistence. **This is an open design issue** (SPEC §21.8). Before
a connector accepts sensitive values, decide how tools declare sensitive fields, how those values
are stored, what an approver sees, and how the hash still binds them.

## Required in B5

B5 implements these; see [0006](0006-action-lifecycle.md) for how, and for what remains open.

1. Build every `actions` column from a sealed plan. Nothing in the database ties `principal_id`,
   `token_id`, `connector`, `tool` or `expires_at` to `plan_canonical`.
2. Take the plan's `created_at` from the database clock, in the same transaction.
3. Store `canonical_bytes()` unchanged, never as `jsonb`.
4. Load with `load_plan`, then compare each column with the plan body. Execute only loaded plans,
   and compare hashes rather than model objects.
5. Check expiry of the plan, the row and the approval. `load_plan` does not check expiry.
6. Check the approval: same action and hash, `approved`, unexpired, from an authorised approver
   who is not the agent.
7. Re-read the token and principal: they match, and neither is revoked or expired.
8. Confirm the tool still exists with the same fingerprint, and re-validate the arguments.
9. Re-evaluate policy. Refuse on `deny`; require approval if `allow` became `approve`; decide
   what a changed policy digest means (SPEC §21.7).
10. Re-resolve and compare the target and resources.
11. Claim with one conditional `approved` to `applying` transition, commit, then apply. Never
    retry; a crash after the claim means `unknown` (decide reconciliation, SPEC §21.6).
12. Enforce state transitions and approval recording in the database. Today the runtime role can
    insert an approval for an action in any state.
13. Audit each transition without raw arguments.

Also still open, and not addressed here: a `write` tool may declare a delete effect or no
preconditions. Tighten the plan model, or check it per connector, before B6.
