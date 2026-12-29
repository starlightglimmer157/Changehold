"""Token revocation through a narrow SECURITY DEFINER function.

The runtime role gets EXECUTE on one function instead of UPDATE on agent_tokens. The function can
only set revoked_at = now() on a token that is not yet revoked, so the runtime role cannot
un-revoke a token, backdate a revocation or touch any other column. Rationale:
docs/decisions/0002-agent-tokens.md.

Revision ID: 0002
Revises: 0001
"""

from alembic import op

revision = "0002"
down_revision: str | None = "0001"
branch_labels: str | None = None
depends_on: str | None = None

UPGRADE = [
    # plpgsql, not SQL: each statement takes a fresh snapshot, so a revocation committed by a
    # concurrent call is visible to the second SELECT. search_path is pinned because the
    # function runs with its owner's privileges.
    """
    CREATE FUNCTION sentinel.revoke_agent_token(target_token_id uuid)
        RETURNS TABLE (token_revoked_at timestamptz, newly_revoked boolean)
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
    AS $$
    DECLARE
        stamp timestamptz;
    BEGIN
        UPDATE sentinel.agent_tokens AS t
            SET revoked_at = now()
            WHERE t.id = target_token_id AND t.revoked_at IS NULL
            RETURNING t.revoked_at INTO stamp;
        IF FOUND THEN
            RETURN QUERY SELECT stamp, true;
            RETURN;
        END IF;

        SELECT t.revoked_at INTO stamp FROM sentinel.agent_tokens AS t WHERE t.id = target_token_id;
        IF FOUND THEN
            RETURN QUERY SELECT stamp, false;
        END IF;
        -- Unknown token: no rows.
    END
    $$
    """,
    "REVOKE ALL ON FUNCTION sentinel.revoke_agent_token(uuid) FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION sentinel.revoke_agent_token(uuid) TO sentinel_app",
]


def upgrade() -> None:
    for statement in UPGRADE:
        op.execute(statement)


def downgrade() -> None:
    op.execute("DROP FUNCTION sentinel.revoke_agent_token(uuid)")
