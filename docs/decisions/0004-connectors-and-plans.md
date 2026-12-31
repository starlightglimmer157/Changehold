# 0004: Connectors and effect-bound plans (B4)

Status: accepted for B4.

SPEC §8 defines the connector contract (`describe`, `resolve`, `plan`, `apply`) and the
guarantee levels. SPEC §9 defines what a plan binds and requires RFC 8785 with SHA-256. These
are the choices the SPEC leaves open.

## Connector contract

```python
class Connector(ABC):
    id: ClassVar[str]                                       # e.g. "postgres"
    def describe(self) -> tuple[ToolDefinition, ...]
    def resolve(self, tool, arguments) -> Resolution         # target + canonical resources
    def plan(self, tool, arguments, resolution) -> ProposedChange  # effects + preconditions
    def apply(self, plan: Plan) -> NoReturn                  # B4: always raises
```

- `resolve` and `plan` may read the target but must not change it. They receive arguments
  already validated against the tool's schema.
- `apply` exists so the shape of the contract is settled, but in B4 it always raises
  `ApplyUnavailableError`. There is no simulated success path. B5 adds the claim, and B6 and
  B7 implement `apply` for real targets.
- Connectors are Python classes the application instantiates in `connectors/registry.py`.
  Nothing a request contains can select a class, an import path or a connector that is not in
  that list.

## Tool catalogue

- A `ToolDefinition` has a connector id, an operation, a description, an `effect_class` (SPEC
  §7.2), a `guarantee` (SPEC §8.3), a schema version and a strict Pydantic argument model.
- Its name is `connector.operation`, lowercase and validated.
- `ToolCatalogue` rejects at construction: duplicate connectors, duplicate tools, tools whose
  connector does not match, invalid ids, and argument schemas containing floats.
- `tool_names()` is sorted, so the catalogue is deterministic.
- **Policy integration.** At startup the backend builds the catalogue first, then loads the
  policy with `known_tools=catalogue.tool_names()`. A rule naming a tool the catalogue does not
  offer stops startup (SPEC §7.1). The policy package depends only on a collection of strings,
  so it imports no connector code.
- **Fingerprint.** A tool's fingerprint is the SHA-256 of the canonical JSON of its name,
  schema version, effect class, guarantee level and argument JSON Schema. It is stored in every
  plan, so B5 can refuse a plan made under a different tool definition.
- The fake connector exists only in `development`. In `production` the catalogue is empty
  until B6 and B7 add real connectors.

## Arguments

- Argument models subclass `ToolArguments`: strict, `extra="forbid"`, frozen and hiding inputs
  in errors.
- `"5"` is not `5`, `1` is not `true`, and unknown fields are rejected.
- Errors report locations and error types (`record_id: string_pattern_mismatch`), never values.
- Arguments end up in the plan, so they must never carry secrets.
- Resource identifiers in arguments are only requests. The connector's `resolve` decides what
  they refer to, in canonical form, and fails if they do not exist.

## Effects and preconditions

- `ResourceRef(kind, id)` names a resolved resource. `TargetRef(connector, system)` names the
  system, never a credential.
- `Effect(resource, operation, changes)` uses `operation` of `create`, `update` or `delete`.
  Each `FieldChange` has `before` and `after`.
- Consistency is checked: an update changes at least one field, a create has no `before`, a
  delete has no `after`, and no field appears twice.
- `redacted: true` hides a field's values from the preview. A redacted change cannot carry
  values. Redaction hides values from reviewers but does not unbind them: what will be written
  is still fixed by the canonical arguments in the plan.
- Preconditions are typed data, never callables: `resource_exists`, `resource_absent`,
  `version_equals`, `field_equals` and `content_sha256`.
- Effects and preconditions may refer only to resources that were resolved.

### Captured, checked and enforced are different things

| Stage | What it means | Who does it |
|---|---|---|
| Captured | The plan records what was observed (version 3, status `open`) | `plan()`, B4 |
| Checked | Before applying, the connector compares the current state with the plan | `apply()`, B6/B7 |
| Enforced | The check and the write are one atomic, conditional operation | Only the target can |

Capturing a precondition guarantees nothing about the moment of the write. A PostgreSQL
connector can enforce `version_equals` with `UPDATE ... WHERE version = $1` inside a
transaction (`transactional`). A filesystem connector can compare `content_sha256` and then
write, but another process can change the file in between (`best_effort`, SPEC §8.2). The tool's
declared `guarantee` is part of the plan and its hash, so reviewers see which kind they are
approving.

## Plan model

`PlanBody` holds every security-relevant field. `Plan` is `PlanBody` plus `plan_hash`.

| Field | Source |
|---|---|
| `format` | `"sentinel.plan/1"` |
| `agent` | B2 `AuthenticatedAgent`: principal id, principal name, token id (the run identity) |
| `connector`, `tool`, `effect_class`, `guarantee`, `schema_version`, `schema_fingerprint` | The catalogue's `ToolDefinition` |
| `arguments` | The validated arguments, as canonical JSON |
| `target`, `resources` | `resolve()` |
| `effects`, `preconditions` | `plan()` |
| `policy` | B3 `PolicyDecision`: decision, reason, rule, revision, digest |
| `created_at`, `expires_at` | The caller. UTC, lifetime 1 minute to 24 hours |

- Plans are deeply immutable: frozen models, tuples, and `FrozenJsonObject` for JSON values.
- A denied decision or a `read` tool cannot form a plan. SPEC §10.2 runs reads directly.
- The canonical form must fit B1's 64 KiB `actions.plan_canonical` limit.

## Canonical form and hash

- **Serialization.** `canonical_bytes()` produces RFC 8785 (JCS) bytes from the body's JSON
  form, using the `rfc8785` package by Trail of Bits. It is pure Python, has no dependencies and
  is typed.
  - `json.dumps(sort_keys=True)` is not used: it sorts by code point rather than by UTF-16
    code units, and it escapes non-ASCII.
  - The tests include the RFC's §3.2.3 sorting vector and its §3.2.4 string bytes.
- **Plan JSON subset.** Strings must be valid Unicode, with no lone surrogates, and are not
  normalised. Integers must be within ±(2^53 − 1). Floats are rejected outright, so no
  float-formatting question arises. Keys are strings. Anything else raises
  `CanonicalizationError`.
- **Timestamps** are always UTC with six fractional digits and `Z`, for example
  `2027-01-01T12:00:00.000000Z`. One instant has exactly one representation.
- **Optional fields** are always present, as `null` when empty. No field is ever omitted.
- **Hash.** `plan_hash` is the lowercase hex SHA-256 of the canonical bytes of `PlanBody`. It
  excludes only itself. This equals PostgreSQL's `sha256(plan_canonical)` from B1, which a test
  confirms.

## Integrity

| Step | Function |
|---|---|
| Construction | `plan_tool_call(...)` builds a `PlanBody` from trusted inputs |
| Serialization | `PlanBody.canonical_bytes()` |
| Hashing | `seal_plan(body)` |
| Verification | `Plan(...)` always recomputes the hash, and `verify_plan(plan)` repeats it |
| Loading | `load_plan(bytes, hash)` checks the hash and that the bytes are exactly canonical |

A `Plan` with a hash that does not match its body cannot be constructed, so a supplied hash is
never trusted. Tests change each security-relevant field in turn and confirm the hash changes
and verification fails.

## What a plan hash is not

- **Not encryption.** The plan is readable by anyone who can read the database.
- **Not authentication.** Anyone can compute the SHA-256 of any bytes. The hash proves that a
  stored plan is the one an approver saw. It does not prove who created the plan. That comes
  from B2 identity, B1 grants, and in future an approval record bound to the hash (B5).
- **Not proof the target is unchanged.** It fixes what was observed and proposed at planning
  time. Whether the target still matches is decided by the preconditions at apply time, at
  the declared guarantee level.

## Limitations

- No real connectors yet. The fake connector is in-memory and claims only `best_effort`.
- Argument-, resource- and effect-class conditions in policy are not supported (policy format
  v1).
- B4 persists nothing. B5 stores `canonical_bytes()` in `actions.plan_canonical` and relies on
  the database to compute `plan_hash`.

## What later batches must do

[0005](0005-connector-hardening.md) tightens this record and has the full B5 list, the
`schema_version` rule and the open sensitive-data issue.

- **B5:**
  - persist `plan_canonical` and the hash;
  - on load, use `load_plan`;
  - re-check expiry, approval against `plan_hash`, the token and principal, the current policy
    decision and the tool fingerprint before claiming;
  - then call `apply`.
- **B6 (PostgreSQL):**
  - `resolve` and `plan` run read-only queries;
  - `apply` checks every precondition and writes in one transaction, verifying row counts;
  - declare `transactional` only where that holds.
- **B7 (filesystem):**
  - resolve paths within the configured root without following symlinks out;
  - capture `content_sha256`;
  - declare `best_effort` and fail closed on detected drift.
