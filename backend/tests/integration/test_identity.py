"""Agent identity against real PostgreSQL, through the runtime role exactly as the backend runs."""

import hashlib
import logging
import secrets
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg import errors
from pydantic import ValidationError

from sentinel.db import repositories
from sentinel.db.database import Database
from sentinel.identity import service
from sentinel.identity.authentication import (
    AuthenticationError,
    RejectionAuditLimiter,
    TokenAuthenticator,
)
from sentinel.identity.schemas import IssueToken, RegisterPrincipal
from sentinel.identity.tokens import generate_token, token_digest

pytestmark = pytest.mark.integration

Conn = psycopg.Connection[Any]


def _name() -> str:
    return f"agent-{secrets.token_hex(4)}"


def _issue(
    database: Database, principal_id: UUID, lifetime: timedelta = timedelta(hours=1)
) -> tuple[str, UUID]:
    issued = service.issue_token(database, IssueToken(principal_id=principal_id, lifetime=lifetime))
    return issued.token.get_secret_value(), issued.token_id


@pytest.fixture
def principal_id(database: Database) -> UUID:
    return service.register_principal(database, RegisterPrincipal(name=_name())).id


@pytest.fixture
def authenticator(database: Database) -> TokenAuthenticator:
    return TokenAuthenticator(database)


def _events(superuser: Conn, event_type: str, key: str, value: UUID) -> list[dict[str, Any]]:
    rows = superuser.execute(
        "SELECT actor_type, metadata FROM sentinel.audit_events"
        " WHERE event_type = %s AND metadata ->> %s = %s ORDER BY created_at",
        (event_type, key, str(value)),
    ).fetchall()
    return [{"actor_type": actor, **metadata} for actor, metadata in rows]


def _expire(superuser: Conn, token_id: UUID) -> None:
    # Test-only: move both timestamps into the past (the schema needs expires_at > created_at).
    superuser.execute(
        "UPDATE sentinel.agent_tokens SET created_at = now() - interval '2 hours',"
        " expires_at = now() - interval '1 second' WHERE id = %s",
        (token_id,),
    )


def _revoke_principal(superuser: Conn, principal_id: UUID) -> None:
    # Principal revocation is an admin feature (B8); simulate it directly.
    superuser.execute(
        "UPDATE sentinel.principals SET revoked_at = now() WHERE id = %s", (principal_id,)
    )


# --- Principals -------------------------------------------------------------------------------


def test_register_principal_is_audited(database: Database, superuser: Conn) -> None:
    principal = service.register_principal(database, RegisterPrincipal(name=_name()))

    assert principal.active
    assert service.get_principal(database, principal.id) == principal
    assert service.find_principal(database, principal.name) == principal
    events = _events(superuser, "principal.registered", "principal_id", principal.id)
    assert events == [
        {"actor_type": "system", "interface": "cli", "principal_id": str(principal.id)}
    ]


def test_duplicate_principal_is_rejected_and_nothing_is_written(
    database: Database, superuser: Conn
) -> None:
    name = _name()
    first = service.register_principal(database, RegisterPrincipal(name=name))

    with pytest.raises(service.PrincipalAlreadyExistsError, match="already exists"):
        service.register_principal(database, RegisterPrincipal(name=name))

    count = superuser.execute(
        "SELECT count(*) FROM sentinel.audit_events WHERE event_type = 'principal.registered'"
        " AND metadata ->> 'principal_id' = %s",
        (str(first.id),),
    ).fetchone()
    assert count == (1,)


@pytest.mark.parametrize("name", ["", "Data-Agent", "has space", "x" * 65, "../etc"])
def test_principal_names_are_validated_before_the_database(name: str) -> None:
    with pytest.raises(ValidationError):
        RegisterPrincipal(name=name)


def test_unknown_principal_lookups_return_none(database: Database) -> None:
    assert service.get_principal(database, uuid4()) is None
    assert service.find_principal(database, "no-such-agent") is None


# --- Issuance ---------------------------------------------------------------------------------


def test_issued_token_is_stored_only_as_its_digest(
    database: Database, principal_id: UUID, superuser: Conn
) -> None:
    token, token_id = _issue(database, principal_id)

    row = superuser.execute(
        "SELECT token_hash, t::text FROM sentinel.agent_tokens t WHERE id = %s", (token_id,)
    ).fetchone()
    assert row is not None
    assert row[0] == hashlib.sha256(token.encode()).digest()
    assert token not in row[1]
    assert token.encode().hex() not in row[1]


def test_issuance_is_audited_without_secrets(
    database: Database, principal_id: UUID, superuser: Conn
) -> None:
    token, token_id = _issue(database, principal_id)

    events = _events(superuser, "token.issued", "token_id", token_id)
    assert len(events) == 1
    assert events[0]["principal_id"] == str(principal_id)
    dumped = str(events)
    assert token not in dumped
    assert token_digest(token).hex() not in dumped


def test_each_issuance_creates_a_distinct_token(database: Database, principal_id: UUID) -> None:
    issued = [_issue(database, principal_id) for _ in range(5)]

    assert len({token for token, _ in issued}) == 5
    assert len({token_id for _, token_id in issued}) == 5


def test_issued_token_repr_hides_the_secret(database: Database, principal_id: UUID) -> None:
    issued = service.issue_token(database, IssueToken(principal_id=principal_id))
    token = issued.token.get_secret_value()

    assert token not in repr(issued)
    assert token not in str(issued)
    assert token not in issued.model_dump_json()


def test_expiry_uses_the_requested_lifetime(
    database: Database, principal_id: UUID, superuser: Conn
) -> None:
    issued = service.issue_token(
        database, IssueToken(principal_id=principal_id, lifetime=timedelta(hours=3))
    )

    row = superuser.execute(
        "SELECT expires_at - created_at FROM sentinel.agent_tokens WHERE id = %s",
        (issued.token_id,),
    ).fetchone()
    assert row == (timedelta(hours=3),)


@pytest.mark.parametrize(
    "lifetime", [timedelta(0), timedelta(minutes=4), timedelta(days=8), timedelta(hours=-1)]
)
def test_lifetime_bounds_are_enforced(lifetime: timedelta) -> None:
    with pytest.raises(ValidationError):
        IssueToken(principal_id=uuid4(), lifetime=lifetime)


def test_issuing_to_an_unknown_principal_fails(database: Database, superuser: Conn) -> None:
    unknown = uuid4()
    with pytest.raises(service.PrincipalNotFoundError):
        service.issue_token(database, IssueToken(principal_id=unknown))
    assert _events(superuser, "token.issued", "principal_id", unknown) == []


def test_issuing_to_a_revoked_principal_fails(
    database: Database, principal_id: UUID, superuser: Conn
) -> None:
    _revoke_principal(superuser, principal_id)

    with pytest.raises(service.PrincipalInactiveError):
        service.issue_token(database, IssueToken(principal_id=principal_id))
    count = superuser.execute(
        "SELECT count(*) FROM sentinel.agent_tokens WHERE principal_id = %s", (principal_id,)
    ).fetchone()
    assert count == (0,)


def test_database_failure_during_issuance_hides_the_token(
    database: Database,
    principal_id: UUID,
    superuser: Conn,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A unique-violation on the digest quotes the row in its DETAIL. None of it may surface."""
    collision = generate_token()
    _, existing_id = _issue(database, principal_id)
    superuser.execute(
        "UPDATE sentinel.agent_tokens SET token_hash = %s WHERE id = %s",
        (token_digest(collision), existing_id),
    )
    monkeypatch.setattr(service, "generate_token", lambda: collision)
    caplog.set_level(logging.DEBUG)

    with pytest.raises(service.TokenIssuanceError) as caught:
        service.issue_token(database, IssueToken(principal_id=principal_id))

    surfaced = f"{caught.value!r} {caught.value} {caught.value.__cause__!r} {caplog.text}"
    assert caught.value.__cause__ is None and caught.value.__suppress_context__
    assert collision not in surfaced
    assert token_digest(collision).hex() not in surfaced
    # The failed transaction left no new token and no issuance event.
    count = superuser.execute(
        "SELECT count(*) FROM sentinel.agent_tokens WHERE principal_id = %s", (principal_id,)
    ).fetchone()
    assert count == (1,)


def test_issuance_rolls_back_if_the_audit_write_fails(
    database: Database,
    principal_id: UUID,
    superuser: Conn,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken_audit(*args: Any, **kwargs: Any) -> Any:
        raise errors.CheckViolation("simulated audit failure")

    monkeypatch.setattr(repositories, "append_audit_event", broken_audit)

    with pytest.raises(service.TokenIssuanceError):
        service.issue_token(database, IssueToken(principal_id=principal_id))

    count = superuser.execute(
        "SELECT count(*) FROM sentinel.agent_tokens WHERE principal_id = %s", (principal_id,)
    ).fetchone()
    assert count == (0,)


# --- Authentication ---------------------------------------------------------------------------


def test_valid_token_yields_the_agent_context(
    database: Database, principal_id: UUID, authenticator: TokenAuthenticator
) -> None:
    token, token_id = _issue(database, principal_id)
    principal = service.get_principal(database, principal_id)
    assert principal is not None

    agent = authenticator.authenticate(token)

    assert agent.principal_id == principal_id
    assert agent.token_id == token_id
    assert agent.principal_name == principal.name
    assert set(type(agent).model_fields) == {"principal_id", "principal_name", "token_id"}


@pytest.mark.parametrize(
    "token",
    ["", "not-a-token", "sgat_short", "Bearer sgat_" + "A" * 43, "sgat_" + "A" * 43 + " "],
)
def test_malformed_tokens_are_rejected_without_a_query(
    database: Database, token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_query(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("malformed tokens must not reach the database")

    monkeypatch.setattr(repositories, "find_token_for_authentication", no_query)

    with pytest.raises(AuthenticationError):
        TokenAuthenticator(database).authenticate(token)


def test_unknown_token_is_rejected_and_not_audited(
    authenticator: TokenAuthenticator, superuser: Conn
) -> None:
    before = superuser.execute("SELECT count(*) FROM sentinel.audit_events").fetchone()
    with pytest.raises(AuthenticationError):
        authenticator.authenticate(generate_token())
    after = superuser.execute("SELECT count(*) FROM sentinel.audit_events").fetchone()
    assert before == after


def test_expired_token_is_rejected(
    database: Database, principal_id: UUID, authenticator: TokenAuthenticator, superuser: Conn
) -> None:
    token, token_id = _issue(database, principal_id)
    _expire(superuser, token_id)

    with pytest.raises(AuthenticationError):
        authenticator.authenticate(token)
    assert [e["reason"] for e in _events(superuser, "auth.rejected", "token_id", token_id)] == [
        "token_expired"
    ]


def test_revoked_token_fails_on_the_next_request(
    database: Database, principal_id: UUID, authenticator: TokenAuthenticator
) -> None:
    token, token_id = _issue(database, principal_id)
    authenticator.authenticate(token)

    service.revoke_token(database, token_id)

    with pytest.raises(AuthenticationError):
        authenticator.authenticate(token)


def test_tokens_of_a_revoked_principal_stop_working(
    database: Database, principal_id: UUID, authenticator: TokenAuthenticator, superuser: Conn
) -> None:
    token, token_id = _issue(database, principal_id)
    _revoke_principal(superuser, principal_id)

    with pytest.raises(AuthenticationError):
        authenticator.authenticate(token)
    reasons = [e["reason"] for e in _events(superuser, "auth.rejected", "token_id", token_id)]
    assert reasons == ["principal_revoked"]


def test_all_failures_look_identical(
    database: Database, principal_id: UUID, authenticator: TokenAuthenticator, superuser: Conn
) -> None:
    revoked, revoked_id = _issue(database, principal_id)
    service.revoke_token(database, revoked_id)
    expired, expired_id = _issue(database, principal_id)
    _expire(superuser, expired_id)

    messages = set()
    for token in ["garbage", generate_token(), revoked, expired]:
        with pytest.raises(AuthenticationError) as caught:
            authenticator.authenticate(token)
        messages.add((type(caught.value), str(caught.value), caught.value.args))
    assert messages == {(AuthenticationError, "Authentication failed", ("Authentication failed",))}


def test_rejection_audit_is_rate_limited(
    database: Database, principal_id: UUID, superuser: Conn
) -> None:
    token, token_id = _issue(database, principal_id)
    service.revoke_token(database, token_id)
    authenticator = TokenAuthenticator(database, RejectionAuditLimiter(window_seconds=3600))

    for _ in range(20):
        with pytest.raises(AuthenticationError):
            authenticator.authenticate(token)

    assert len(_events(superuser, "auth.rejected", "token_id", token_id)) == 1


def test_rejection_audit_failure_still_rejects(
    database: Database,
    principal_id: UUID,
    authenticator: TokenAuthenticator,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token, token_id = _issue(database, principal_id)
    service.revoke_token(database, token_id)

    def broken_audit(*args: Any, **kwargs: Any) -> Any:
        raise errors.CheckViolation("simulated audit failure")

    monkeypatch.setattr(repositories, "append_audit_event", broken_audit)

    with pytest.raises(AuthenticationError):
        authenticator.authenticate(token)


def test_authentication_fails_closed_when_the_database_is_down(
    server: Any, migrated_database: str
) -> None:
    db = Database(server.settings(migrated_database), server.app)
    db.open()
    token, _ = _issue(db, service.register_principal(db, RegisterPrincipal(name=_name())).id)
    db.close()

    with pytest.raises(Exception) as caught:  # noqa: PT011 - any error, as long as it is not success
        TokenAuthenticator(db).authenticate(token)
    assert not isinstance(caught.value, AssertionError)
    assert token not in str(caught.value)


def test_no_raw_token_in_logs(
    database: Database,
    principal_id: UUID,
    authenticator: TokenAuthenticator,
    superuser: Conn,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    token, token_id = _issue(database, principal_id)
    authenticator.authenticate(token)
    service.revoke_token(database, token_id)
    with pytest.raises(AuthenticationError):
        authenticator.authenticate(token)
    with pytest.raises(AuthenticationError):
        authenticator.authenticate(token[:-1])

    assert caplog.records, "expected the identity modules to log something"
    assert token not in caplog.text
    assert token[:-1] not in caplog.text
    assert token_digest(token).hex() not in caplog.text


# --- Revocation -------------------------------------------------------------------------------


def test_revocation_is_persistent_and_audited(
    database: Database, principal_id: UUID, superuser: Conn
) -> None:
    _, token_id = _issue(database, principal_id)

    result = service.revoke_token(database, token_id)

    assert result.newly_revoked
    row = superuser.execute(
        "SELECT revoked_at FROM sentinel.agent_tokens WHERE id = %s", (token_id,)
    ).fetchone()
    assert row == (result.revoked_at,)
    assert len(_events(superuser, "token.revoked", "token_id", token_id)) == 1


def test_repeated_revocation_keeps_the_first_timestamp(
    database: Database, principal_id: UUID, superuser: Conn
) -> None:
    _, token_id = _issue(database, principal_id)
    first = service.revoke_token(database, token_id)

    second = service.revoke_token(database, token_id)

    assert not second.newly_revoked
    assert second.revoked_at == first.revoked_at
    assert len(_events(superuser, "token.revoked", "token_id", token_id)) == 1


def test_revoking_an_unknown_token_fails(database: Database) -> None:
    with pytest.raises(service.TokenNotFoundError):
        service.revoke_token(database, uuid4())


def test_revocation_changes_only_revoked_at(
    database: Database, principal_id: UUID, superuser: Conn
) -> None:
    _, token_id = _issue(database, principal_id)
    columns = "id, principal_id, token_hash, created_at, expires_at"
    query = f"SELECT {columns} FROM sentinel.agent_tokens WHERE id = %s"  # noqa: S608
    before = superuser.execute(query, (token_id,)).fetchone()

    service.revoke_token(database, token_id)

    assert superuser.execute(query, (token_id,)).fetchone() == before


def test_revocation_in_a_rolled_back_transaction_has_no_effect(
    database: Database,
    principal_id: UUID,
    authenticator: TokenAuthenticator,
) -> None:
    token, token_id = _issue(database, principal_id)

    with pytest.raises(RuntimeError), database.transaction() as conn:
        assert repositories.revoke_agent_token(conn, token_id) is not None
        raise RuntimeError("abort")

    assert authenticator.authenticate(token).token_id == token_id


# --- Runtime role permissions for revocation --------------------------------------------------


def _runtime(database: Database, query: Any, params: Any = None) -> None:
    with database.transaction() as conn:
        conn.execute(query, params)


@pytest.mark.parametrize(
    "query",
    [
        "UPDATE sentinel.agent_tokens SET revoked_at = NULL",
        "UPDATE sentinel.agent_tokens SET revoked_at = now()",
        "UPDATE sentinel.agent_tokens SET expires_at = now() + interval '1 year'",
        "UPDATE sentinel.agent_tokens SET principal_id = principal_id",
        "UPDATE sentinel.principals SET revoked_at = NULL",
        "DELETE FROM sentinel.agent_tokens",
        "ALTER FUNCTION sentinel.revoke_agent_token(uuid) SECURITY INVOKER",
        "CREATE OR REPLACE FUNCTION sentinel.revoke_agent_token(target_token_id uuid)"
        " RETURNS TABLE (token_revoked_at timestamptz, newly_revoked boolean)"
        " LANGUAGE sql AS 'SELECT now(), true'",
    ],
)
def test_runtime_role_cannot_bypass_the_revocation_function(database: Database, query: Any) -> None:
    with pytest.raises(errors.InsufficientPrivilege):
        _runtime(database, query)


def test_revocation_function_cannot_unrevoke_or_backdate(
    database: Database, principal_id: UUID, superuser: Conn
) -> None:
    _, token_id = _issue(database, principal_id)
    first = service.revoke_token(database, token_id)

    for _ in range(3):
        service.revoke_token(database, token_id)

    row = superuser.execute(
        "SELECT revoked_at FROM sentinel.agent_tokens WHERE id = %s", (token_id,)
    ).fetchone()
    assert row == (first.revoked_at,)


def test_revocation_function_privileges(superuser: Conn) -> None:
    row = superuser.execute(
        "SELECT p.prosecdef, p.proowner::regrole::text, p.proconfig,"
        " has_function_privilege('sentinel_app', p.oid, 'EXECUTE'),"
        " has_function_privilege('public', p.oid, 'EXECUTE')"
        " FROM pg_proc p WHERE p.oid = 'sentinel.revoke_agent_token(uuid)'::regprocedure"
    ).fetchone()

    assert row == (True, "sentinel_migrator", ["search_path=pg_catalog, pg_temp"], True, False)


def test_runtime_role_still_has_no_update_privilege(superuser: Conn) -> None:
    rows = superuser.execute(
        "SELECT table_name, column_name FROM information_schema.column_privileges"
        " WHERE grantee = 'sentinel_app' AND privilege_type IN ('UPDATE', 'DELETE')"
    ).fetchall()
    assert rows == []


@pytest.fixture
def principal_with_tokens(database: Database) -> Iterator[tuple[UUID, list[UUID]]]:
    principal = service.register_principal(database, RegisterPrincipal(name=_name()))
    yield principal.id, [_issue(database, principal.id)[1] for _ in range(2)]


def test_revoking_one_token_leaves_the_others_valid(
    database: Database,
    principal_with_tokens: tuple[UUID, list[UUID]],
    superuser: Conn,
) -> None:
    _, (first, second) = principal_with_tokens

    service.revoke_token(database, first)

    rows = dict(
        superuser.execute(
            "SELECT id, revoked_at IS NOT NULL FROM sentinel.agent_tokens WHERE id = ANY(%s)",
            ([first, second],),
        ).fetchall()
    )
    assert rows == {first: True, second: False}
