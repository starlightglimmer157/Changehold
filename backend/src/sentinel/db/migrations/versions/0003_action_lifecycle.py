"""Action lifecycle: operator registry, state machine, approval binding, claims and recovery.

The runtime role loses its direct INSERT on actions and approvals. Every lifecycle change goes
through a SECURITY DEFINER function owned by the migrator, and a trigger enforces the permitted
transitions and column immutability for every role that is subject to triggers. Rationale:
docs/decisions/0006-action-lifecycle.md.

Revision ID: 0003
Revises: 0002
"""

from alembic import context, op
from sqlalchemy import text

revision = "0003"
down_revision: str | None = "0002"
branch_labels: str | None = None
depends_on: str | None = None

# As in 0001: plain SQL, and no percent signs (the driver treats them as parameter markers).
# Every function pins search_path. Errors for invalid input are raised with SQLSTATE 22023 and
# a stable code word as the message; expected business outcomes are returned, not raised.
# Every callable function is SECURITY DEFINER, owned by the migrator.
# Deadlines (plan, approval, token, lease) are compared with clock_timestamp(), the real time,
# never now(): now() is the start of the transaction, which is stale after a wait for a row lock.
# now() remains for column defaults and recorded timestamps (state_changed_at, revoked_at), and in
# create_action and cancel_action, which are not on the claim path.
UPGRADE = [
    # Actions and approvals created before B5 have no lifecycle metadata to adopt.
    """
    DO $$
    BEGIN
        IF EXISTS (SELECT 1 FROM sentinel.actions) OR EXISTS (SELECT 1 FROM sentinel.approvals)
        THEN
            RAISE EXCEPTION 'migration 0003 requires empty actions and approvals tables';
        END IF;
    END
    $$
    """,
    # --- Operator registry: identity records for human approvers, not authentication (B8).
    r"""
    CREATE TABLE sentinel.operators (
        id          uuid        NOT NULL DEFAULT uuidv7(),
        name        text        NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        revoked_at  timestamptz,
        CONSTRAINT operators_pkey PRIMARY KEY (id),
        CONSTRAINT operators_name_key UNIQUE (name),
        CONSTRAINT operators_name_format CHECK (name ~ '^[a-z0-9][a-z0-9_.@-]{0,63}$'),
        CONSTRAINT operators_revoked_after_created
            CHECK (revoked_at IS NULL OR revoked_at >= created_at)
    )
    """,
    "GRANT SELECT ON sentinel.operators TO sentinel_app",
    "GRANT INSERT (name) ON sentinel.operators TO sentinel_app",
    # --- Lifecycle columns on actions.
    r"""
    ALTER TABLE sentinel.actions
        ADD COLUMN requires_approval boolean     NOT NULL DEFAULT false,
        ADD COLUMN state_changed_at  timestamptz NOT NULL DEFAULT now(),
        ADD COLUMN state_reason      text,
        ADD COLUMN claim_id          uuid,
        ADD COLUMN claimed_at        timestamptz,
        ADD COLUMN lease_expires_at  timestamptz,
        ADD CONSTRAINT actions_state_reason_format
            CHECK (state_reason IS NULL OR state_reason ~ '^[a-z][a-z0-9_]{0,63}$'),
        -- pending/approved/rejected exist only for approve plans; planned only for allow plans.
        ADD CONSTRAINT actions_approval_matches_state CHECK (
            NOT (state IN ('pending', 'approved', 'rejected') AND NOT requires_approval)
            AND NOT (state = 'planned' AND requires_approval)
        ),
        ADD CONSTRAINT actions_claim_complete CHECK (
            (claim_id IS NULL AND claimed_at IS NULL AND lease_expires_at IS NULL)
            OR (claim_id IS NOT NULL AND claimed_at IS NOT NULL AND lease_expires_at > claimed_at)
        ),
        ADD CONSTRAINT actions_claim_matches_state CHECK (
            CASE
                WHEN state IN ('applying', 'applied', 'failed', 'unknown') THEN claim_id IS NOT NULL
                WHEN state = 'stale' THEN true
                ELSE claim_id IS NULL
            END
        )
    """,
    """
    CREATE INDEX actions_applying_lease_idx ON sentinel.actions (lease_expires_at)
        WHERE state = 'applying'
    """,
    # --- Approvals reference a registered operator.
    """
    ALTER TABLE sentinel.approvals
        ADD COLUMN approver_id uuid NOT NULL,
        ADD CONSTRAINT approvals_approver_fkey FOREIGN KEY (approver_id)
            REFERENCES sentinel.operators (id) ON DELETE RESTRICT ON UPDATE RESTRICT
    """,
    "CREATE INDEX approvals_approver_id_idx ON sentinel.approvals (approver_id)",
    # --- The state machine, enforced for every role subject to triggers (not superusers who
    # disable them, nor session_replication_role = replica).
    """
    CREATE FUNCTION sentinel.actions_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
    BEGIN
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.principal_id IS DISTINCT FROM OLD.principal_id
           OR NEW.token_id IS DISTINCT FROM OLD.token_id
           OR NEW.connector IS DISTINCT FROM OLD.connector
           OR NEW.tool IS DISTINCT FROM OLD.tool
           OR NEW.plan_canonical IS DISTINCT FROM OLD.plan_canonical
           OR NEW.created_at IS DISTINCT FROM OLD.created_at
           OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
           OR NEW.requires_approval IS DISTINCT FROM OLD.requires_approval
        THEN
            RAISE EXCEPTION 'action identity and plan columns are immutable';
        END IF;
        IF NEW.state = OLD.state THEN
            RAISE EXCEPTION 'an action update must change its state';
        END IF;
        IF NOT (
            (OLD.state = 'planned' AND NEW.state IN ('applying', 'expired', 'cancelled', 'stale'))
            OR (OLD.state = 'pending'
                AND NEW.state IN ('approved', 'rejected', 'expired', 'cancelled', 'stale'))
            OR (OLD.state = 'approved'
                AND NEW.state IN ('applying', 'expired', 'cancelled', 'stale'))
            OR (OLD.state = 'applying' AND NEW.state IN ('applied', 'stale', 'failed', 'unknown'))
        ) THEN
            RAISE EXCEPTION 'action state transition not allowed'
                USING DETAIL = OLD.state || ' to ' || NEW.state;
        END IF;
        -- Claim columns are written once, on the transition to applying, and never again.
        IF NEW.state <> 'applying' AND (
            NEW.claim_id IS DISTINCT FROM OLD.claim_id
            OR NEW.claimed_at IS DISTINCT FROM OLD.claimed_at
            OR NEW.lease_expires_at IS DISTINCT FROM OLD.lease_expires_at
        ) THEN
            RAISE EXCEPTION 'claim columns change only when an action is claimed';
        END IF;
        NEW.state_changed_at := now();
        RETURN NEW;
    END
    $$
    """,
    """
    CREATE TRIGGER actions_guard BEFORE UPDATE ON sentinel.actions
        FOR EACH ROW EXECUTE FUNCTION sentinel.actions_guard()
    """,
    # --- Internal helper: lifecycle audit events. Not callable by the runtime role.
    """
    CREATE FUNCTION sentinel.record_action_event(
        p_action uuid, p_event text, p_actor text, p_principal uuid, p_token uuid,
        p_operator uuid, p_metadata jsonb
    ) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    BEGIN
        INSERT INTO sentinel.audit_events
            (event_type, actor_type, principal_id, token_id, operator_id, action_id, metadata)
        VALUES (p_event, p_actor, p_principal, p_token, p_operator::text, p_action, p_metadata);
    END
    $$
    """,
    # --- Operators.
    """
    CREATE FUNCTION sentinel.revoke_operator(p_operator uuid)
        RETURNS TABLE (operator_revoked_at timestamptz, newly_revoked boolean)
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DECLARE
        stamp timestamptz;
    BEGIN
        UPDATE sentinel.operators AS o SET revoked_at = now()
            WHERE o.id = p_operator AND o.revoked_at IS NULL
            RETURNING o.revoked_at INTO stamp;
        IF FOUND THEN
            RETURN QUERY SELECT stamp, true;
            RETURN;
        END IF;
        SELECT o.revoked_at INTO stamp FROM sentinel.operators AS o WHERE o.id = p_operator;
        IF FOUND THEN
            RETURN QUERY SELECT stamp, false;
        END IF;
    END
    $$
    """,
    # --- Creation: every column is derived from the plan bytes, inside PostgreSQL.
    """
    CREATE FUNCTION sentinel.create_action(p_plan bytea, p_plan_hash bytea)
        RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DECLARE
        doc jsonb;
        v_principal uuid;
        v_token uuid;
        v_connector text;
        v_tool text;
        v_created timestamptz;
        v_expires timestamptz;
        v_decision text;
        v_effect text;
        v_state text;
        v_id uuid;
        v_hash bytea;
    BEGIN
        IF p_plan IS NULL OR p_plan_hash IS NULL THEN
            RAISE EXCEPTION 'plan_missing' USING ERRCODE = '22023';
        END IF;
        IF octet_length(p_plan) > 65536 THEN
            RAISE EXCEPTION 'plan_too_large' USING ERRCODE = '22023';
        END IF;
        IF sha256(p_plan) <> p_plan_hash THEN
            RAISE EXCEPTION 'plan_hash_mismatch' USING ERRCODE = '22023';
        END IF;
        BEGIN
            doc := convert_from(p_plan, 'UTF8')::jsonb;
        EXCEPTION WHEN OTHERS THEN
            RAISE EXCEPTION 'plan_not_json' USING ERRCODE = '22023';
        END;
        IF jsonb_typeof(doc) <> 'object' OR doc ->> 'format' IS DISTINCT FROM 'sentinel.plan/1' THEN
            RAISE EXCEPTION 'plan_format_unsupported' USING ERRCODE = '22023';
        END IF;
        v_decision := doc -> 'policy' ->> 'decision';
        v_effect := doc ->> 'effect_class';
        IF v_decision IS NULL OR v_decision NOT IN ('allow', 'approve')
           OR v_effect IS NULL OR v_effect NOT IN ('write', 'destructive', 'external')
        THEN
            RAISE EXCEPTION 'plan_not_executable' USING ERRCODE = '22023';
        END IF;
        BEGIN
            v_principal := (doc -> 'agent' ->> 'principal_id')::uuid;
            v_token := (doc -> 'agent' ->> 'token_id')::uuid;
            v_created := (doc ->> 'created_at')::timestamptz;
            v_expires := (doc ->> 'expires_at')::timestamptz;
        EXCEPTION WHEN OTHERS THEN
            RAISE EXCEPTION 'plan_fields_invalid' USING ERRCODE = '22023';
        END;
        v_connector := doc ->> 'connector';
        v_tool := doc ->> 'tool';
        IF v_principal IS NULL OR v_token IS NULL OR v_created IS NULL OR v_expires IS NULL
           OR v_connector IS NULL OR v_tool IS NULL
           OR split_part(v_tool, '.', 1) <> v_connector
           OR doc -> 'target' ->> 'connector' IS DISTINCT FROM v_connector
        THEN
            RAISE EXCEPTION 'plan_fields_invalid' USING ERRCODE = '22023';
        END IF;
        IF v_created > now() OR v_created < now() - interval '5 minutes' THEN
            RAISE EXCEPTION 'plan_created_at_out_of_range' USING ERRCODE = '22023';
        END IF;
        IF v_expires <= now() THEN
            RAISE EXCEPTION 'plan_expired' USING ERRCODE = '22023';
        END IF;
        -- The submitting token must be live and belong to the plan's principal. FOR SHARE makes
        -- a concurrent revocation wait for this transaction.
        PERFORM 1 FROM sentinel.agent_tokens AS t
            JOIN sentinel.principals AS p ON p.id = t.principal_id
            WHERE t.id = v_token AND t.principal_id = v_principal
              AND t.revoked_at IS NULL AND t.expires_at > now() AND p.revoked_at IS NULL
            FOR SHARE OF t, p;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'agent_inactive' USING ERRCODE = '22023';
        END IF;

        v_state := CASE WHEN v_decision = 'approve' THEN 'pending' ELSE 'planned' END;
        INSERT INTO sentinel.actions
            (principal_id, token_id, connector, tool, plan_canonical, expires_at,
             requires_approval, state)
        VALUES
            (v_principal, v_token, v_connector, v_tool, p_plan, v_expires,
             v_decision = 'approve', v_state)
        RETURNING id, plan_hash INTO v_id, v_hash;

        PERFORM sentinel.record_action_event(
            v_id, 'action.created', 'agent', v_principal, v_token, NULL,
            jsonb_build_object(
                'plan_hash', encode(v_hash, 'hex'), 'tool', v_tool,
                'decision', v_decision, 'state', v_state
            )
        );
        RETURN v_id;
    END
    $$
    """,
    # --- Human decision, bound to the action and the exact plan hash.
    """
    CREATE FUNCTION sentinel.decide_action(
        p_action uuid, p_plan_hash bytea, p_operator uuid, p_decision text,
        p_valid_seconds integer
    ) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DECLARE
        a sentinel.actions;
    BEGIN
        IF p_action IS NULL OR p_plan_hash IS NULL OR p_operator IS NULL
           OR p_decision IS NULL OR p_decision NOT IN ('approved', 'rejected')
           OR (p_decision = 'approved'
               AND (p_valid_seconds IS NULL OR p_valid_seconds NOT BETWEEN 1 AND 86400))
           OR (p_decision = 'rejected' AND p_valid_seconds IS NOT NULL)
        THEN
            RAISE EXCEPTION 'decision_arguments_invalid' USING ERRCODE = '22023';
        END IF;
        -- FOR SHARE: a concurrent operator revocation waits until this decision is recorded.
        PERFORM 1 FROM sentinel.operators
            WHERE id = p_operator AND revoked_at IS NULL FOR SHARE;
        IF NOT FOUND THEN
            RETURN 'operator_inactive';
        END IF;
        SELECT * INTO a FROM sentinel.actions WHERE id = p_action FOR UPDATE;
        IF NOT FOUND THEN
            RETURN 'not_found';
        END IF;
        IF a.plan_hash <> p_plan_hash THEN
            RETURN 'plan_hash_mismatch';
        END IF;
        IF a.state <> 'pending' THEN
            RETURN 'not_pending';
        END IF;
        IF a.expires_at <= clock_timestamp() THEN
            UPDATE sentinel.actions SET state = 'expired', state_reason = 'plan_expired'
                WHERE id = a.id;
            PERFORM sentinel.record_action_event(
                a.id, 'action.expired', 'system', NULL, NULL, NULL,
                jsonb_build_object('plan_hash', encode(a.plan_hash, 'hex'),
                                   'reason', 'plan_expired')
            );
            RETURN 'expired';
        END IF;

        INSERT INTO sentinel.approvals
            (action_id, plan_hash, decision, operator_id, approver_id, expires_at)
        VALUES (
            a.id, a.plan_hash, p_decision, p_operator::text, p_operator,
            CASE WHEN p_decision = 'approved'
                THEN least(clock_timestamp() + make_interval(secs => p_valid_seconds), a.expires_at)
            END
        );
        UPDATE sentinel.actions
            SET state = p_decision, state_reason = p_decision || '_by_operator'
            WHERE id = a.id;
        PERFORM sentinel.record_action_event(
            a.id, 'action.' || p_decision, 'operator', NULL, NULL, p_operator,
            jsonb_build_object('plan_hash', encode(a.plan_hash, 'hex'))
        );
        RETURN p_decision;
    END
    $$
    """,
    # --- Pre-claim invalidation (stale or expired), for checks only the application can make.
    """
    CREATE FUNCTION sentinel.invalidate_action(p_action uuid, p_state text, p_reason text)
        RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DECLARE
        a sentinel.actions;
    BEGIN
        IF p_action IS NULL OR p_state IS NULL OR p_state NOT IN ('stale', 'expired')
           OR p_reason IS NULL
        THEN
            RAISE EXCEPTION 'invalidation_arguments_invalid' USING ERRCODE = '22023';
        END IF;
        SELECT * INTO a FROM sentinel.actions WHERE id = p_action FOR UPDATE;
        IF NOT FOUND THEN
            RETURN 'not_found';
        END IF;
        IF a.state NOT IN ('planned', 'pending', 'approved') THEN
            RETURN 'not_invalidatable';
        END IF;
        UPDATE sentinel.actions SET state = p_state, state_reason = p_reason WHERE id = a.id;
        PERFORM sentinel.record_action_event(
            a.id, 'action.' || p_state, 'system', NULL, NULL, NULL,
            jsonb_build_object('plan_hash', encode(a.plan_hash, 'hex'), 'reason', p_reason)
        );
        RETURN p_state;
    END
    $$
    """,
    # --- Cancellation by an operator, or by the agent that owns the action.
    """
    CREATE FUNCTION sentinel.cancel_action(p_action uuid, p_operator uuid, p_token uuid)
        RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DECLARE
        a sentinel.actions;
        v_principal uuid;
    BEGIN
        IF p_action IS NULL OR (p_operator IS NULL) = (p_token IS NULL) THEN
            RAISE EXCEPTION 'cancellation_arguments_invalid' USING ERRCODE = '22023';
        END IF;
        IF p_operator IS NOT NULL THEN
            PERFORM 1 FROM sentinel.operators
                WHERE id = p_operator AND revoked_at IS NULL FOR SHARE;
            IF NOT FOUND THEN
                RETURN 'operator_inactive';
            END IF;
        ELSE
            SELECT t.principal_id INTO v_principal FROM sentinel.agent_tokens AS t
                JOIN sentinel.principals AS p ON p.id = t.principal_id
                WHERE t.id = p_token AND t.revoked_at IS NULL AND t.expires_at > now()
                  AND p.revoked_at IS NULL
                FOR SHARE OF t, p;
            IF NOT FOUND THEN
                RETURN 'agent_inactive';
            END IF;
        END IF;
        SELECT * INTO a FROM sentinel.actions WHERE id = p_action FOR UPDATE;
        IF NOT FOUND OR (p_token IS NOT NULL AND a.principal_id <> v_principal) THEN
            RETURN 'not_found';  -- another agent's action is indistinguishable from none
        END IF;
        IF a.state NOT IN ('planned', 'pending', 'approved') THEN
            RETURN 'not_cancellable';
        END IF;
        UPDATE sentinel.actions
            SET state = 'cancelled',
                state_reason = CASE WHEN p_operator IS NOT NULL
                    THEN 'cancelled_by_operator' ELSE 'cancelled_by_agent' END
            WHERE id = a.id;
        IF p_operator IS NOT NULL THEN
            PERFORM sentinel.record_action_event(
                a.id, 'action.cancelled', 'operator', NULL, NULL, p_operator,
                jsonb_build_object('plan_hash', encode(a.plan_hash, 'hex'))
            );
        ELSE
            PERFORM sentinel.record_action_event(
                a.id, 'action.cancelled', 'agent', v_principal, p_token, NULL,
                jsonb_build_object('plan_hash', encode(a.plan_hash, 'hex'))
            );
        END IF;
        RETURN 'cancelled';
    END
    $$
    """,
    # --- The claim: one conditional transition, rechecking authorization in the same row lock.
    """
    CREATE FUNCTION sentinel.claim_action(p_action uuid, p_lease_seconds integer)
        RETURNS TABLE (outcome text, claim_id uuid, lease_expires_at timestamptz)
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DECLARE
        a sentinel.actions;
        ap sentinel.approvals;
        v_reason text;
        v_state text;
        v_claim uuid;
        v_claimed timestamptz;
        v_lease timestamptz;
    BEGIN
        IF p_action IS NULL OR p_lease_seconds IS NULL
           OR p_lease_seconds NOT BETWEEN 1 AND 86400
        THEN
            RAISE EXCEPTION 'claim_arguments_invalid' USING ERRCODE = '22023';
        END IF;
        SELECT * INTO a FROM sentinel.actions AS x WHERE x.id = p_action FOR UPDATE;
        IF NOT FOUND THEN
            RETURN QUERY SELECT 'not_found'::text, NULL::uuid, NULL::timestamptz;
            RETURN;
        END IF;
        IF a.state NOT IN ('planned', 'approved') THEN
            RETURN QUERY SELECT 'not_claimable'::text, NULL::uuid, NULL::timestamptz;
            RETURN;
        END IF;

        IF a.expires_at <= clock_timestamp() THEN
            v_state := 'expired';
            v_reason := 'plan_expired';
        ELSIF a.state = 'approved' THEN
            SELECT * INTO ap FROM sentinel.approvals AS y
                WHERE y.action_id = a.id AND y.plan_hash = a.plan_hash AND y.decision = 'approved';
            IF NOT FOUND THEN
                v_state := 'stale';
                v_reason := 'approval_missing';
            ELSIF ap.expires_at <= clock_timestamp() THEN
                v_state := 'expired';
                v_reason := 'approval_expired';
            ELSE
                PERFORM 1 FROM sentinel.operators AS o
                    WHERE o.id = ap.approver_id AND o.revoked_at IS NULL FOR SHARE;
                IF NOT FOUND THEN
                    v_state := 'stale';
                    v_reason := 'approver_revoked';
                END IF;
            END IF;
        END IF;
        IF v_state IS NULL THEN
            PERFORM 1 FROM sentinel.agent_tokens AS t
                JOIN sentinel.principals AS p ON p.id = t.principal_id
                WHERE t.id = a.token_id AND t.principal_id = a.principal_id
                  AND t.revoked_at IS NULL AND t.expires_at > clock_timestamp()
                  AND p.revoked_at IS NULL
                FOR SHARE OF t, p;
            IF NOT FOUND THEN
                v_state := 'stale';
                v_reason := 'agent_inactive';
            END IF;
        END IF;

        IF v_state IS NOT NULL THEN
            UPDATE sentinel.actions AS x SET state = v_state, state_reason = v_reason
                WHERE x.id = a.id;
            PERFORM sentinel.record_action_event(
                a.id, 'action.' || v_state, 'system', NULL, NULL, NULL,
                jsonb_build_object('plan_hash', encode(a.plan_hash, 'hex'), 'reason', v_reason)
            );
            RETURN QUERY SELECT v_state, NULL::uuid, NULL::timestamptz;
            RETURN;
        END IF;

        v_claim := uuidv7();
        v_claimed := clock_timestamp();
        v_lease := v_claimed + make_interval(secs => p_lease_seconds);
        UPDATE sentinel.actions AS x
            SET state = 'applying', state_reason = NULL, claim_id = v_claim,
                claimed_at = v_claimed, lease_expires_at = v_lease
            WHERE x.id = a.id;
        PERFORM sentinel.record_action_event(
            a.id, 'action.claimed', 'system', NULL, NULL, NULL,
            jsonb_build_object('plan_hash', encode(a.plan_hash, 'hex'),
                               'claim_id', v_claim::text)
        );
        RETURN QUERY SELECT 'claimed'::text, v_claim, v_lease;
    END
    $$
    """,
    # --- Recording the outcome: only the holder of the current claim, only while applying.
    """
    CREATE FUNCTION sentinel.finish_action(
        p_action uuid, p_claim uuid, p_state text, p_reason text
    ) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DECLARE
        a sentinel.actions;
    BEGIN
        IF p_action IS NULL OR p_claim IS NULL OR p_reason IS NULL OR p_state IS NULL
           OR p_state NOT IN ('applied', 'stale', 'failed', 'unknown')
        THEN
            RAISE EXCEPTION 'finish_arguments_invalid' USING ERRCODE = '22023';
        END IF;
        SELECT * INTO a FROM sentinel.actions WHERE id = p_action FOR UPDATE;
        IF NOT FOUND THEN
            RETURN 'not_found';
        END IF;
        IF a.state <> 'applying' OR a.claim_id IS DISTINCT FROM p_claim THEN
            RETURN 'not_claim_holder';
        END IF;
        UPDATE sentinel.actions SET state = p_state, state_reason = p_reason WHERE id = a.id;
        PERFORM sentinel.record_action_event(
            a.id, 'action.' || p_state, 'system', NULL, NULL, NULL,
            jsonb_build_object('plan_hash', encode(a.plan_hash, 'hex'), 'reason', p_reason,
                               'claim_id', p_claim::text)
        );
        RETURN 'recorded';
    END
    $$
    """,
    # --- Recovery: an expired lease means unknown. Never a retry.
    """
    CREATE FUNCTION sentinel.recover_abandoned_actions(p_limit integer)
        RETURNS integer
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DECLARE
        r record;
        n integer := 0;
    BEGIN
        IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000 THEN
            RAISE EXCEPTION 'recovery_arguments_invalid' USING ERRCODE = '22023';
        END IF;
        FOR r IN
            SELECT id, plan_hash, claim_id FROM sentinel.actions
                WHERE state = 'applying' AND lease_expires_at <= clock_timestamp()
                ORDER BY lease_expires_at
                LIMIT p_limit
                FOR UPDATE SKIP LOCKED
        LOOP
            UPDATE sentinel.actions SET state = 'unknown', state_reason = 'lease_expired'
                WHERE id = r.id;
            PERFORM sentinel.record_action_event(
                r.id, 'action.unknown', 'system', NULL, NULL, NULL,
                jsonb_build_object('plan_hash', encode(r.plan_hash, 'hex'),
                                   'reason', 'lease_expired', 'claim_id', r.claim_id::text)
            );
            n := n + 1;
        END LOOP;
        RETURN n;
    END
    $$
    """,
    # --- Expiry sweep for actions nobody tried to claim.
    """
    CREATE FUNCTION sentinel.expire_due_actions(p_limit integer)
        RETURNS integer
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DECLARE
        r record;
        n integer := 0;
    BEGIN
        IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 1000 THEN
            RAISE EXCEPTION 'expiry_arguments_invalid' USING ERRCODE = '22023';
        END IF;
        FOR r IN
            SELECT id, plan_hash FROM sentinel.actions
                WHERE state IN ('planned', 'pending', 'approved')
                  AND expires_at <= clock_timestamp()
                ORDER BY expires_at
                LIMIT p_limit
                FOR UPDATE SKIP LOCKED
        LOOP
            UPDATE sentinel.actions SET state = 'expired', state_reason = 'plan_expired'
                WHERE id = r.id;
            PERFORM sentinel.record_action_event(
                r.id, 'action.expired', 'system', NULL, NULL, NULL,
                jsonb_build_object('plan_hash', encode(r.plan_hash, 'hex'),
                                   'reason', 'plan_expired')
            );
            n := n + 1;
        END LOOP;
        RETURN n;
    END
    $$
    """,
    # --- Privileges: functions instead of direct writes.
    "REVOKE INSERT ON sentinel.actions FROM sentinel_app",
    "REVOKE INSERT ON sentinel.approvals FROM sentinel_app",
]

# Functions the runtime role may execute. record_action_event and actions_guard are internal.
RUNTIME_FUNCTIONS = [
    "sentinel.revoke_operator(uuid)",
    "sentinel.create_action(bytea, bytea)",
    "sentinel.decide_action(uuid, bytea, uuid, text, integer)",
    "sentinel.invalidate_action(uuid, text, text)",
    "sentinel.cancel_action(uuid, uuid, uuid)",
    "sentinel.claim_action(uuid, integer)",
    "sentinel.finish_action(uuid, uuid, text, text)",
    "sentinel.recover_abandoned_actions(integer)",
    "sentinel.expire_due_actions(integer)",
]
INTERNAL_FUNCTIONS = [
    "sentinel.record_action_event(uuid, text, text, uuid, uuid, uuid, jsonb)",
    "sentinel.actions_guard()",
]


def upgrade() -> None:
    for statement in UPGRADE:
        op.execute(statement)
    for function in RUNTIME_FUNCTIONS + INTERNAL_FUNCTIONS:
        op.execute(f"REVOKE ALL ON FUNCTION {function} FROM PUBLIC")
    for function in RUNTIME_FUNCTIONS:
        op.execute(f"GRANT EXECUTE ON FUNCTION {function} TO sentinel_app")


def downgrade() -> None:
    if not context.is_offline_mode():
        bind = op.get_bind()
        for table in ("operators", "approvals", "actions"):
            has_rows = bind.execute(
                text(f"SELECT EXISTS (SELECT 1 FROM sentinel.{table})")  # noqa: S608
            ).scalar_one()
            if has_rows:
                raise RuntimeError(
                    f"Refusing to downgrade: sentinel.{table} contains rows. Downgrading would "
                    "discard lifecycle and approver records."
                )
    for function in RUNTIME_FUNCTIONS + INTERNAL_FUNCTIONS[:1]:
        op.execute(f"DROP FUNCTION {function}")
    op.execute("DROP TRIGGER actions_guard ON sentinel.actions")
    op.execute("DROP FUNCTION sentinel.actions_guard()")
    op.execute("DROP INDEX sentinel.approvals_approver_id_idx")
    op.execute(
        "ALTER TABLE sentinel.approvals DROP CONSTRAINT approvals_approver_fkey,"
        " DROP COLUMN approver_id"
    )
    op.execute("DROP INDEX sentinel.actions_applying_lease_idx")
    op.execute(
        "ALTER TABLE sentinel.actions"
        " DROP CONSTRAINT actions_claim_matches_state,"
        " DROP CONSTRAINT actions_claim_complete,"
        " DROP CONSTRAINT actions_approval_matches_state,"
        " DROP CONSTRAINT actions_state_reason_format,"
        " DROP COLUMN lease_expires_at, DROP COLUMN claimed_at, DROP COLUMN claim_id,"
        " DROP COLUMN state_reason, DROP COLUMN state_changed_at, DROP COLUMN requires_approval"
    )
    op.execute("DROP TABLE sentinel.operators")
    # Restore exactly the B1 grants.
    op.execute(
        "GRANT INSERT (principal_id, token_id, connector, tool, plan_canonical, expires_at)"
        " ON sentinel.actions TO sentinel_app"
    )
    op.execute(
        "GRANT INSERT (action_id, plan_hash, decision, operator_id, expires_at)"
        " ON sentinel.approvals TO sentinel_app"
    )
