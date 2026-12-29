# 0003: Policy engine (B3)

Status: accepted for B3.

SPEC §7 requires YAML, safe parsing, Pydantic validation, default deny, explicit `allow`,
`deny` and `approve`, and deny > approve > allow. These are the choices it leaves open.
[examples/policies/sample.yaml](../../examples/policies/sample.yaml) is a working example.

## Why YAML

Operators write and review the policy by hand, in version control, next to code. YAML is
readable, supports comments and is what SPEC §5 specifies. Its dangers (arbitrary object
construction, aliases, duplicate keys) are addressed by the loader rather than by choosing
another format.

## Schema (format version 1)

```yaml
version: 1               # format version; anything but the integer 1 is rejected
revision: 2027-01-15.1   # operator's label; must be quoted if YAML would read it as a date
rules:
  - id: data-agent-writes          # unique; [a-z0-9][a-z0-9_.-]{0,63}
    description: optional text
    agents: [data-agent]           # principal names, exactly as registered
    tools: [postgres.update_customer]
    decision: approve              # allow | approve | deny
```

**Changed from SPEC §7.4.** The SPEC's example nests `agents → tools → decision`. A flat rule
list is used instead, because:

- every rule has an id, which decisions and audit events can name (SPEC §7.3);
- one rule can cover several agents or tools without repeating itself;
- "every agent" can be expressed once, for deny rules.

SPEC §7.4 says the schema should be finalised before implementation, so this does not
contradict it.

**Not in v1:** argument constraints, effect classes, resource identifiers and run flags (SPEC
§7.2). They need connectors (B4) to define what tools, arguments and resources exist. A later
format version can add them; v1 files will keep their meaning.

## Validation

- Pydantic strict mode with `extra="forbid"`. Nothing is coerced. `"1"` is not `1`, and `true`
  or `1.0` is not version `1`. Unquoted `yes` or a date is not a string.
- Rejected: unknown fields, missing fields, empty lists, duplicate entries, duplicate rule ids,
  malformed agent or tool names, and partial wildcards such as `postgres.*`.
- Lists are stored as tuples, so a loaded policy cannot be changed in memory.
- Errors give the location and the problem (`rules.2.decision: Input should be ...`), never the
  offending value.
- `parse_policy(..., known_tools=...)` rejects rules naming tools no connector provides
  (SPEC §7.1, "unknown tools are rejected"). It has no effect until B4 supplies the catalogue.

## Safe loading

- `yaml.SafeLoader` never constructs Python objects, so `!!python/...` tags are errors. Nothing
  in a policy can run code, import modules or call the shell.
- The loader adds three restrictions on top:
  - **Aliases** (`&a` / `*a`) are rejected. They enable "billion laughs" expansion and hide
    what a rule actually says.
  - **Duplicate keys** are rejected. PyYAML otherwise keeps the last one silently, so a second
    `decision:` line could turn a `deny` into an `allow`.
  - **Multiple documents** (`---`) are rejected.
- Files must be regular files, valid UTF-8, and at most 256 KiB, checked before parsing.

## Why the evaluator is pure

`evaluate(policy, agent, tool)` reads only its arguments: no database, filesystem, network,
clock or randomness. As a result:

- the same inputs always give the same decision, which SPEC §7.1 requires;
- tests can cover every case exhaustively, including randomised policies;
- a decision can be reproduced later from the recorded policy digest.

It also cannot fail halfway through a side effect. Callers record the decision (B5 and later).

## Identity

`evaluate` accepts only a B2 `AuthenticatedAgent` and matches on its `principal_name`. The
function has no other identity parameter. Request arguments never reach it, so an agent cannot
claim to be someone else. Passing anything other than an `AuthenticatedAgent` raises
`TypeError`.

## Matching

- Agent and tool names are compared exactly and case-sensitively, with no normalisation.
- Tool names must look like `connector.operation` (lowercase). Malformed or empty names are
  denied as `invalid_tool_name` before any rule is consulted.
- `"*"`, quoted, is the only wildcard. It means every agent or every tool, must be the only
  entry in its list, and is **allowed only in deny rules**. A wildcard can therefore never
  grant anything; it can only take permissions away. There are no partial patterns, globs or
  regular expressions.

## Precedence and default deny

1. Collect every rule matching the agent and the tool.
2. None matches: **deny** (`no_matching_rule`). An empty rule list denies everything.
3. Otherwise the strongest decision wins: **deny > approve > allow**. `approve` is never treated
   as `allow`.
4. Among matching rules with the winning decision, the reported rule is the one with the
   smallest `id`, compared by code point. The order of rules in the file never matters.

## Fail closed

The backend loads the policy from `SENTINEL_POLICY_FILE` at startup, before it opens the
database. If the variable is unset, or the file is missing or invalid, the backend does not
start. There is no fallback policy and no "allow everything" mode. `python -m sentinel.cli
check-policy FILE` validates a file without starting anything.

## Versions and lifecycle

- A decision reports both the operator's `revision` label and `policy_digest`, the SHA-256 of
  the exact file bytes. The revision is for people. The digest proves which bytes were in force,
  even if someone forgets to change the revision.
- The policy is loaded once and is immutable. Changing it requires a restart. There is no hot
  reload, which keeps "which policy was active?" simple: the one loaded at the last start. Hot
  reload with last-known-good semantics (SPEC §15) can be added later if restarts become a
  problem.
- No database table: policies live in version control, where they are reviewed.

## Output

`PolicyDecision` holds `decision`, a stable `reason` code, `rule_id`, `policy_revision`,
`policy_digest`, and an `explanation` that is fixed text per reason code. The explanation never
contains rule ids, agent names or policy details, so it is safe to show an agent. `rule_id` and
the revision are meant for operators and audit events. Whether agents see them is decided at
the agent interface (B10).

## Limitations

- No argument, resource or effect-class conditions yet (B4 onwards).
- Unknown-tool rejection waits for the connector catalogue (B4).
- Policy changes need a restart; there is no last-known-good reload.
- One policy per deployment.
