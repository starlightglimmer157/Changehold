"""Operator commands. The only way to issue tokens until B8.

    python -m sentinel.cli register-principal data-agent
    python -m sentinel.cli issue-token data-agent [--lifetime-hours 24]
    python -m sentinel.cli revoke-token <token-id>
    python -m sentinel.cli check-policy <policy.yaml> [--environment development]

The identity commands connect with the runtime role's credentials (SENTINEL_DB_*), like the
backend. Anyone able to run them has the backend's own access, so no HTTP endpoint is exposed
for these operations.
"""

import argparse
import sys
from collections import Counter
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path
from typing import Literal
from uuid import UUID

import psycopg
from psycopg_pool import PoolTimeout
from pydantic import ValidationError

from sentinel.config import Settings
from sentinel.connectors.registry import build_catalogue
from sentinel.db.config import DatabaseSettings, runtime_credentials
from sentinel.db.database import Database, UnsafeDatabaseRoleError
from sentinel.identity import service
from sentinel.identity.schemas import IssueToken, RegisterPrincipal
from sentinel.policy.errors import PolicyError
from sentinel.policy.loader import load_policy_file


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sentinel.cli", description=__doc__.split("\n")[0]
    )
    commands = parser.add_subparsers(dest="command", required=True)

    register = commands.add_parser("register-principal", help="register an agent")
    register.add_argument("name")

    issue = commands.add_parser("issue-token", help="issue a token; prints it once")
    issue.add_argument("principal", help="principal name or ID")
    issue.add_argument("--lifetime-hours", type=float, default=24.0)

    revoke = commands.add_parser("revoke-token", help="revoke a token immediately")
    revoke.add_argument("token_id", type=UUID)

    check = commands.add_parser(
        "check-policy", help="validate a policy file without starting anything"
    )
    check.add_argument("file", type=Path)
    check.add_argument(
        "--environment",
        choices=["development", "production"],
        help="whose tools to check against (default: SENTINEL_ENVIRONMENT, else production)",
    )
    return parser


def _check_policy(path: Path, environment: Literal["development", "production"] | None) -> int:
    """Needs no database: run it before restarting the backend with a new policy.

    Applies the same checks as backend startup, against that environment's tool catalogue.
    """
    try:
        environment = environment or Settings().environment
    except ValidationError:
        print("invalid: SENTINEL_ENVIRONMENT must be development or production", file=sys.stderr)
        return 2
    catalogue = build_catalogue(environment)
    try:
        policy = load_policy_file(
            path,
            known_tools=catalogue.tool_names(),
            read_only_tools=catalogue.read_only_tool_names(),
        )
    except PolicyError as error:
        print(f"invalid for {environment}: {error}", file=sys.stderr)
        return 1
    decisions = Counter(rule.decision for rule in policy.document.rules)
    print(f"valid:    {policy.source}")
    print(f"tools:    {environment} catalogue")
    print(f"revision: {policy.revision}")
    print(f"sha256:   {policy.digest}")
    print(
        f"rules:    {len(policy.document.rules)} "
        f"(allow {decisions['allow']}, approve {decisions['approve']}, deny {decisions['deny']})"
    )
    return 0


def _resolve_principal(database: Database, value: str) -> UUID:
    try:
        return UUID(value)
    except ValueError:
        pass
    found = service.find_principal(database, value)
    if found is None:
        raise service.PrincipalNotFoundError("No such principal")
    return found.id


def _run(database: Database, args: argparse.Namespace) -> None:
    if args.command == "register-principal":
        principal = service.register_principal(database, RegisterPrincipal(name=args.name))
        print(f"principal_id: {principal.id}")
        print(f"name:         {principal.name}")
    elif args.command == "issue-token":
        request = IssueToken(
            principal_id=_resolve_principal(database, args.principal),
            lifetime=timedelta(hours=args.lifetime_hours),
        )
        issued = service.issue_token(database, request)
        print(f"token_id:   {issued.token_id}")
        print(f"expires_at: {issued.expires_at.isoformat()}")
        print("token (shown once; store it now, it cannot be recovered):", file=sys.stderr)
        # The token goes alone to stdout so it can be piped into a secret store.
        print(issued.token.get_secret_value())
    elif args.command == "revoke-token":
        result = service.revoke_token(database, args.token_id)
        state = "revoked" if result.newly_revoked else "already revoked"
        print(f"token {result.token_id} {state} at {result.revoked_at.isoformat()}")


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "check-policy":
        return _check_policy(args.file, args.environment)
    try:
        database = Database(DatabaseSettings(), runtime_credentials())
    except ValidationError as error:
        print(f"Invalid configuration:\n{error}", file=sys.stderr)
        return 2
    try:
        database.open()
        _run(database, args)
    except (service.IdentityError, ValidationError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except (PoolTimeout, UnsafeDatabaseRoleError, psycopg.Error) as error:
        # psycopg messages name the host and role, never the password.
        print(f"error: database unavailable ({type(error).__name__})", file=sys.stderr)
        return 1
    finally:
        database.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
