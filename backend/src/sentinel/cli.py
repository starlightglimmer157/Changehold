"""Operator commands. The only way to issue tokens until B8.

    python -m sentinel.cli register-principal data-agent
    python -m sentinel.cli issue-token data-agent [--lifetime-hours 24]
    python -m sentinel.cli revoke-token <token-id>
    python -m sentinel.cli check-policy <policy.yaml> [--environment development]

    python -m sentinel.cli register-operator alice
    python -m sentinel.cli revoke-operator <operator-id>
    python -m sentinel.cli show-action <action-id>
    python -m sentinel.cli approve-action <action-id> <plan-hash> --operator alice
    python -m sentinel.cli reject-action <action-id> <plan-hash> --operator alice
    python -m sentinel.cli cancel-action <action-id> --operator alice
    python -m sentinel.cli recover-actions | expire-actions

The database commands connect with the runtime role's credentials (SENTINEL_DB_*), like the
backend. Anyone able to run them has the backend's own access, so no HTTP endpoint is exposed
for these operations.

Until B8 adds authentication, this CLI is a trusted component: ``--operator`` names a
registered operator record, and the CLI does not verify that the person typing is that
operator. Operator identity never comes from anything an agent sends.
"""

import argparse
import json
import sys
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import timedelta
from pathlib import Path
from typing import Literal
from uuid import UUID

import psycopg
from psycopg_pool import PoolTimeout
from pydantic import ValidationError

from sentinel.actions import approval, operators
from sentinel.actions.errors import ActionError
from sentinel.actions.executor import expire_due_actions, recover_abandoned_actions
from sentinel.actions.store import load_action
from sentinel.config import Settings
from sentinel.connectors.registry import build_catalogue
from sentinel.db.config import DatabaseSettings, runtime_credentials
from sentinel.db.database import Database, UnsafeDatabaseRoleError
from sentinel.identity import service
from sentinel.identity.schemas import IssueToken, RegisterPrincipal
from sentinel.policy.errors import PolicyError
from sentinel.policy.loader import load_policy_file


def _bounded(low: int, high: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError("must be a whole number") from None
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return value

    return parse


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

    register_operator = commands.add_parser(
        "register-operator", help="register a human approver (an identity record, not a login)"
    )
    register_operator.add_argument("name")

    revoke_operator = commands.add_parser(
        "revoke-operator", help="revoke an operator; their pending approvals stop counting"
    )
    revoke_operator.add_argument("operator_id", type=UUID)

    show = commands.add_parser("show-action", help="print an action's verified plan for review")
    show.add_argument("action_id", type=UUID)

    approve = commands.add_parser("approve-action", help="approve the plan with this exact hash")
    approve.add_argument("action_id", type=UUID)
    approve.add_argument("plan_hash", help="the plan_hash printed by show-action")
    approve.add_argument("--operator", required=True, help="operator name or ID")
    approve.add_argument(
        "--valid-minutes",
        type=_bounded(1, 1440),
        default=60,
        help="approval lifetime, 1 to 1440 minutes; never beyond the plan's expiry",
    )

    reject = commands.add_parser("reject-action", help="reject the plan with this exact hash")
    reject.add_argument("action_id", type=UUID)
    reject.add_argument("plan_hash")
    reject.add_argument("--operator", required=True, help="operator name or ID")

    cancel = commands.add_parser("cancel-action", help="cancel an action that has not started")
    cancel.add_argument("action_id", type=UUID)
    cancel.add_argument("--operator", required=True, help="operator name or ID")

    for name, text in (
        ("recover-actions", "mark applying actions with an expired lease unknown (no retry)"),
        ("expire-actions", "mark unclaimed actions past their expiry expired"),
    ):
        sweep = commands.add_parser(name, help=text)
        sweep.add_argument(
            "--limit", type=_bounded(1, 1000), default=100, help="1 to 1000 actions per run"
        )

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


def _show_action(database: Database, action_id: UUID) -> None:
    loaded = load_action(database, action_id)  # refuses a plan that does not verify
    row = loaded.row
    print(f"action_id:         {row.id}")
    print(f"state:             {row.state}")
    print(f"state_reason:      {row.state_reason or '-'}")
    print(f"requires_approval: {str(row.requires_approval).lower()}")
    print(f"expires_at:        {row.expires_at.isoformat()}")
    print(f"plan_hash:         {loaded.plan.plan_hash}")
    # ASCII-only, so bidirectional or look-alike characters in a plan cannot disguise it.
    print(json.dumps(json.loads(row.plan_canonical), indent=2, sort_keys=True, ensure_ascii=True))


def _run_action_command(database: Database, args: argparse.Namespace) -> None:
    if args.command == "register-operator":
        registered = operators.register_operator(database, args.name)
        print(f"operator_id: {registered.id}")
        print(f"name:        {registered.name}")
    elif args.command == "revoke-operator":
        revocation = operators.revoke_operator(database, args.operator_id)
        state = "revoked" if revocation.newly_revoked else "already revoked"
        print(f"operator {args.operator_id} {state} at {revocation.revoked_at.isoformat()}")
    elif args.command == "show-action":
        _show_action(database, args.action_id)
    elif args.command == "approve-action":
        operator = operators.load_trusted_operator(database, args.operator)
        approval.approve_action(
            database,
            operator,
            args.action_id,
            args.plan_hash,
            valid_for=timedelta(minutes=args.valid_minutes),
        )
        print(f"action {args.action_id} approved by {operator.name}")
    elif args.command == "reject-action":
        operator = operators.load_trusted_operator(database, args.operator)
        approval.reject_action(database, operator, args.action_id, args.plan_hash)
        print(f"action {args.action_id} rejected by {operator.name}")
    elif args.command == "cancel-action":
        operator = operators.load_trusted_operator(database, args.operator)
        approval.cancel_action_as_operator(database, operator, args.action_id)
        print(f"action {args.action_id} cancelled by {operator.name}")
    elif args.command == "recover-actions":
        print(f"marked unknown: {recover_abandoned_actions(database, args.limit)}")
    elif args.command == "expire-actions":
        print(f"marked expired: {expire_due_actions(database, args.limit)}")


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
    else:
        _run_action_command(database, args)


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
    except (service.IdentityError, ActionError, ValueError) as error:
        # ValueError covers pydantic's ValidationError and invalid operator names.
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
