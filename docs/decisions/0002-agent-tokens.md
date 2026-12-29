# 0002: Agent tokens (B2)

Status: accepted for B2.

SPEC §6.1 sets the requirements: at least 256 bits of randomness, the raw token shown once, only
a hash stored, expiry and immediate revocation. These are the choices it leaves open.

## Token format

```text
sgat_<43 characters of base64url>      e.g. sgat_q3Jx...  (48 characters in total)
```

- The body is 32 bytes from `secrets.token_bytes`, giving 256 bits of entropy, encoded as
  unpadded base64url.
- The `sgat_` prefix ("Sentinel Gate agent token") makes leaked tokens easy to recognise, both
  by people and by secret scanners. The prefix adds no entropy.
- Authentication checks the exact format before touching the database. Anything else is
  rejected without a query.

## Storage and lookup

- The stored value is `token_hash = SHA-256(token as UTF-8)`, which is 32 bytes and fits B1's
  `agent_tokens_token_hash_sha256` constraint. A fast hash is appropriate because the input has
  256 bits of entropy (see decision 0001).
- Authentication finds the token by `WHERE token_hash = $1` using the unique index.
- **Timing:** the index comparison is not constant-time. It could at most reveal information
  about the digest, which the attacker cannot steer, because producing a chosen digest would
  mean inverting SHA-256. Measuring that timing therefore does not help guess a valid token.
  This is the standard argument for hash-indexed token lookup. It holds only because tokens are
  high-entropy and never compared in plaintext.
- Malformed tokens fail faster than well-formed ones, since no query runs. This reveals only
  whether a string matches the published format.

## Lifetime

- Every token expires. The default lifetime is 24 hours, and the allowed range is 5 minutes to
  7 days. SPEC calls for short-lived tokens without giving a number; 7 days caps the damage of a
  token that leaks unnoticed.
- `expires_at` is computed from PostgreSQL's clock (`now()` plus the lifetime), the same clock
  that sets `created_at`. Application clock skew cannot violate the schema or shorten a token.
- Authentication compares against PostgreSQL's `now()` for the same reason.

## Revocation

- The runtime role gets no `UPDATE` privilege. A column grant on `revoked_at` would also let it
  set the value back to `NULL`, which un-revokes a token, or set it to an arbitrary time.
- Instead, migration `0002` adds `sentinel.revoke_agent_token(uuid)`, a `SECURITY DEFINER`
  function owned by the migrator. It can only set `revoked_at = now()` on a token that is not
  yet revoked. The runtime role holds `EXECUTE` on it; `PUBLIC` does not.
- **Repeated revocation** succeeds and changes nothing: it returns the original `revoked_at` and
  reports `newly_revoked = false`.
- **Effect:** authentication reads the row on every request, so a revoked token fails on the
  very next request. Nothing is cached.

## Principal status

- A principal with `revoked_at` set cannot receive tokens and cannot authenticate, even with
  tokens issued earlier.
- B2 adds no command to revoke a principal; SPEC §3.2 assigns that to the admin surface (B8).

## Issuance interface

- There is no HTTP issuance endpoint, because no human authentication exists yet (B8). A public
  endpoint would let anyone mint credentials.
- Issuance uses the operator CLI, `python -m sentinel.cli`, connecting with the runtime role's
  credentials. Anyone who can run it on the host or inside the backend container can issue
  tokens. That is the same trust boundary as the backend process itself.
- The CLI uses `argparse`. SPEC §5 names Typer for the CLI; with three commands, the standard
  library avoids a dependency. Switching to Typer is easy if the CLI grows.

## Audit events

| Event | When | Actor |
|---|---|---|
| `principal.registered` | A principal is created | `system` |
| `token.issued` | A token is created | `system` |
| `token.revoked` | A token is newly revoked | `system` |
| `auth.rejected` | A known token is expired or revoked, or its principal is inactive | `anonymous` |

- The CLI has no authenticated operator identity, so administrative events use the `system`
  actor with `"interface": "cli"`. B8 will record the operator.
- Subject identifiers (`principal_id`, `token_id`) go in `metadata`: in the B1 schema those
  columns identify the actor, and the actor here is not the agent.
- Metadata never contains a raw token or a digest.
- **Write amplification:** malformed and unknown tokens are never written to the database, so
  unauthenticated callers cannot generate writes. They are logged at `INFO` without the token.
  Failures with a known token write at most one `auth.rejected` event per token per minute per
  process. Beyond that they are logged only. The limit is held in memory, capped at 10,000
  tokens, and resets on restart.
- Successful authentications are not audited individually, which would mean one write per
  agent request. Later batches audit the operations those requests perform.
