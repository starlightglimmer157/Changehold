"""Initial schema: principals, agent tokens, actions, approvals and audit events.

Requires PostgreSQL 18 (uuidv7) and the roles created by ``python -m sentinel.db.bootstrap``.
Design rationale: docs/decisions/0001-persistence-layer.md.

Revision ID: 0001
Revises:
"""

from alembic import context, op
from sqlalchemy import text

revision = "0001"
down_revision: str | None = None
branch_labels: str | None = None
depends_on: str | None = None

# Plain SQL so the schema reads exactly as PostgreSQL sees it. Avoid "%" in these strings: the
# psycopg driver treats it as a parameter marker.
UPGRADE = [
    r"""
    CREATE TABLE sentinel.principals (
        id          uuid        NOT NULL DEFAULT uuidv7(),
        name        text        NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        revoked_at  timestamptz,
        CONSTRAINT principals_pkey PRIMARY KEY (id),
        CONSTRAINT principals_name_key UNIQUE (name),
        CONSTRAINT principals_name_format CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
        CONSTRAINT principals_revoked_after_created
            CHECK (revoked_at IS NULL OR revoked_at >= created_at)
    )
    """,
    r"""
    CREATE TABLE sentinel.agent_tokens (
        id           uuid        NOT NULL DEFAULT uuidv7(),
        principal_id uuid        NOT NULL,
        token_hash   bytea       NOT NULL,
        created_at   timestamptz NOT NULL DEFAULT now(),
        expires_at   timestamptz NOT NULL,
        revoked_at   timestamptz,
        CONSTRAINT agent_tokens_pkey PRIMARY KEY (id),
        CONSTRAINT agent_tokens_principal_fkey FOREIGN KEY (principal_id)
            REFERENCES sentinel.principals (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
        CONSTRAINT agent_tokens_token_hash_key UNIQUE (token_hash),
        -- Target for the (token_id, principal_id) foreign keys below.
        CONSTRAINT agent_tokens_id_principal_key UNIQUE (id, principal_id),
        CONSTRAINT agent_tokens_token_hash_sha256 CHECK (octet_length(token_hash) = 32),
        CONSTRAINT agent_tokens_expires_after_created CHECK (expires_at > created_at),
        CONSTRAINT agent_tokens_revoked_after_created
            CHECK (revoked_at IS NULL OR revoked_at >= created_at)
    )
    """,
    "CREATE INDEX agent_tokens_principal_id_idx ON sentinel.agent_tokens (principal_id)",
    r"""
    CREATE TABLE sentinel.actions (
        id             uuid        NOT NULL DEFAULT uuidv7(),
        principal_id   uuid        NOT NULL,
        token_id       uuid        NOT NULL,
        connector      text        NOT NULL,
        tool           text        NOT NULL,
        state          text        NOT NULL DEFAULT 'planned',
        plan_canonical bytea       NOT NULL,
        plan_hash      bytea       NOT NULL GENERATED ALWAYS AS (sha256(plan_canonical)) STORED,
        created_at     timestamptz NOT NULL DEFAULT now(),
        expires_at     timestamptz NOT NULL,
        CONSTRAINT actions_pkey PRIMARY KEY (id),
        CONSTRAINT actions_token_fkey FOREIGN KEY (token_id, principal_id)
            REFERENCES sentinel.agent_tokens (id, principal_id)
            ON DELETE RESTRICT ON UPDATE RESTRICT,
        -- Target for approvals: a decision binds to the hash this action stores.
        CONSTRAINT actions_id_plan_hash_key UNIQUE (id, plan_hash),
        CONSTRAINT actions_connector_format CHECK (connector ~ '^[a-z][a-z0-9_]{0,63}$'),
        CONSTRAINT actions_tool_format CHECK (tool ~ '^[a-z][a-z0-9_.]{0,127}$'),
        CONSTRAINT actions_state_valid CHECK (state IN (
            'planned', 'pending', 'approved', 'rejected', 'expired', 'cancelled',
            'applying', 'applied', 'stale', 'failed', 'unknown'
        )),
        CONSTRAINT actions_plan_size CHECK (octet_length(plan_canonical) BETWEEN 2 AND 65536),
        CONSTRAINT actions_expires_after_created CHECK (expires_at > created_at)
    )
    """,
    "CREATE INDEX actions_token_id_principal_id_idx ON sentinel.actions (token_id, principal_id)",
    "CREATE INDEX actions_state_created_at_idx ON sentinel.actions (state, created_at)",
    r"""
    CREATE TABLE sentinel.approvals (
        id          uuid        NOT NULL DEFAULT uuidv7(),
        action_id   uuid        NOT NULL,
        plan_hash   bytea       NOT NULL,
        decision    text        NOT NULL,
        operator_id text        NOT NULL,
        decided_at  timestamptz NOT NULL DEFAULT now(),
        expires_at  timestamptz,
        CONSTRAINT approvals_pkey PRIMARY KEY (id),
        CONSTRAINT approvals_action_fkey FOREIGN KEY (action_id, plan_hash)
            REFERENCES sentinel.actions (id, plan_hash) ON DELETE RESTRICT ON UPDATE RESTRICT,
        CONSTRAINT approvals_action_id_key UNIQUE (action_id),
        CONSTRAINT approvals_decision_valid CHECK (decision IN ('approved', 'rejected')),
        CONSTRAINT approvals_operator_id_length CHECK (char_length(operator_id) BETWEEN 1 AND 200),
        CONSTRAINT approvals_expiry_matches_decision CHECK (
            (decision = 'approved' AND expires_at IS NOT NULL AND expires_at > decided_at)
            OR (decision = 'rejected' AND expires_at IS NULL)
        )
    )
    """,
    r"""
    CREATE TABLE sentinel.audit_events (
        id           uuid        NOT NULL DEFAULT uuidv7(),
        event_type   text        NOT NULL,
        actor_type   text        NOT NULL,
        principal_id uuid,
        token_id     uuid,
        operator_id  text,
        action_id    uuid,
        metadata     jsonb       NOT NULL DEFAULT '{}'::jsonb,
        created_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
        CONSTRAINT audit_events_pkey PRIMARY KEY (id),
        CONSTRAINT audit_events_token_fkey FOREIGN KEY (token_id, principal_id)
            REFERENCES sentinel.agent_tokens (id, principal_id)
            ON DELETE RESTRICT ON UPDATE RESTRICT,
        CONSTRAINT audit_events_action_fkey FOREIGN KEY (action_id)
            REFERENCES sentinel.actions (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
        CONSTRAINT audit_events_event_type_format CHECK (
            event_type ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$' AND char_length(event_type) <= 64
        ),
        CONSTRAINT audit_events_actor_type_valid
            CHECK (actor_type IN ('agent', 'operator', 'system', 'anonymous')),
        CONSTRAINT audit_events_actor_identity CHECK (
            CASE actor_type
                WHEN 'agent' THEN
                    principal_id IS NOT NULL AND token_id IS NOT NULL AND operator_id IS NULL
                WHEN 'operator' THEN
                    operator_id IS NOT NULL AND principal_id IS NULL AND token_id IS NULL
                ELSE principal_id IS NULL AND token_id IS NULL AND operator_id IS NULL
            END
        ),
        CONSTRAINT audit_events_operator_id_length
            CHECK (operator_id IS NULL OR char_length(operator_id) BETWEEN 1 AND 200),
        CONSTRAINT audit_events_metadata_object CHECK (jsonb_typeof(metadata) = 'object'),
        CONSTRAINT audit_events_metadata_size CHECK (octet_length(metadata::text) <= 16384)
    )
    """,
    """
    CREATE INDEX audit_events_action_id_created_at_idx
        ON sentinel.audit_events (action_id, created_at)
    """,
    """
    CREATE INDEX audit_events_token_id_principal_id_idx
        ON sentinel.audit_events (token_id, principal_id)
    """,
    "CREATE INDEX audit_events_created_at_idx ON sentinel.audit_events (created_at)",
    # Rejects UPDATE, DELETE and TRUNCATE from every role, including the owner. The owner
    # (sentinel_migrator) or a superuser can still disable the trigger deliberately.
    """
    CREATE FUNCTION sentinel.audit_events_append_only() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
    BEGIN
        RAISE EXCEPTION 'audit_events is append-only' USING DETAIL = 'Rejected: ' || TG_OP;
    END
    $$
    """,
    """
    CREATE TRIGGER audit_events_append_only
        BEFORE UPDATE OR DELETE OR TRUNCATE ON sentinel.audit_events
        FOR EACH STATEMENT EXECUTE FUNCTION sentinel.audit_events_append_only()
    """,
    # Runtime privileges: read everything, insert only the columns callers may choose.
    # Identifiers, timestamps and the initial action state are always assigned by PostgreSQL.
    "GRANT USAGE ON SCHEMA sentinel TO sentinel_app",
    """
    GRANT SELECT ON sentinel.principals, sentinel.agent_tokens, sentinel.actions,
        sentinel.approvals, sentinel.audit_events TO sentinel_app
    """,
    "GRANT INSERT (name) ON sentinel.principals TO sentinel_app",
    """
    GRANT INSERT (principal_id, token_hash, expires_at)
        ON sentinel.agent_tokens TO sentinel_app
    """,
    """
    GRANT INSERT (principal_id, token_id, connector, tool, plan_canonical, expires_at)
        ON sentinel.actions TO sentinel_app
    """,
    """
    GRANT INSERT (action_id, plan_hash, decision, operator_id, expires_at)
        ON sentinel.approvals TO sentinel_app
    """,
    """
    GRANT INSERT (event_type, actor_type, principal_id, token_id, operator_id, action_id, metadata)
        ON sentinel.audit_events TO sentinel_app
    """,
]

TABLES = ["audit_events", "approvals", "actions", "agent_tokens", "principals"]


def upgrade() -> None:
    for statement in UPGRADE:
        op.execute(statement)


def downgrade() -> None:
    if not context.is_offline_mode():
        _refuse_if_any_rows()
    for table in TABLES:
        op.execute(f"DROP TABLE sentinel.{table}")
    op.execute("DROP FUNCTION sentinel.audit_events_append_only()")
    op.execute("REVOKE USAGE ON SCHEMA sentinel FROM sentinel_app")


def _refuse_if_any_rows() -> None:
    bind = op.get_bind()
    for table in TABLES:
        # Table names come from the fixed list above, never from input.
        has_rows = bind.execute(
            text(f"SELECT EXISTS (SELECT 1 FROM sentinel.{table})")  # noqa: S608
        ).scalar_one()
        if has_rows:
            raise RuntimeError(
                f"Refusing to downgrade: sentinel.{table} contains rows. Downgrading would "
                "destroy them, including audit history."
            )
