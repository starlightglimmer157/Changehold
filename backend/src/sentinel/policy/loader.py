"""Load and validate a policy file.

The policy is operator configuration, read once from ``SENTINEL_POLICY_FILE`` at startup. It is
never read from a path an agent supplies. Changing it requires a restart. The loaded ``Policy``
is immutable, and its SHA-256 digest identifies exactly which bytes produced each decision.
"""

import hashlib
import os
import stat
from collections.abc import Collection
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from sentinel.policy.errors import PolicyFileError, PolicySyntaxError, PolicyValidationError
from sentinel.policy.models import WILDCARD, Policy, PolicyDocument

MAX_POLICY_BYTES = 256 * 1024


class PolicySettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_POLICY_", frozen=True)

    # Required: with no policy configured, the backend does not start (SPEC §15).
    file: Path


class _PolicyYamlLoader(yaml.SafeLoader):
    """SafeLoader (no Python objects, no code) that also rejects what policies never need."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        # Aliases enable "billion laughs" expansion and make rules hard to review.
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()  # type: ignore[no-untyped-call]  # missing in the stubs
            raise yaml.composer.ComposerError(
                None,
                None,
                'aliases are not allowed (to match every agent or tool, quote it: "*")',
                event.start_mark,
            )
        return super().compose_node(parent, index)

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        # PyYAML silently keeps the last of duplicate keys; a second "decision:" would win.
        keys: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in keys:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark
                )
            keys.add(key)
        return super().construct_mapping(node, deep=deep)


def _format_yaml_error(error: yaml.YAMLError) -> str:
    # Only the problem and position: str(error) would quote the offending line.
    problem = getattr(error, "problem", None) or "invalid YAML"
    mark = getattr(error, "problem_mark", None)
    if mark is None:
        return str(problem)
    return f"{problem} (line {mark.line + 1}, column {mark.column + 1})"


def _format_validation_error(error: ValidationError) -> str:
    lines = []
    for item in error.errors(include_input=False, include_url=False):
        location = ".".join(str(part) for part in item["loc"]) or "(document)"
        lines.append(f"  {location}: {item['msg']}")
    return "\n".join(lines)


def parse_policy(
    data: bytes,
    *,
    source: str = "<memory>",
    known_tools: Collection[str] | None = None,
    read_only_tools: Collection[str] = (),
) -> Policy:
    """Validate policy bytes. ``known_tools`` rejects rules that name tools no connector
    provides. ``read_only_tools`` rejects ``approve`` rules for reads, which run directly
    (SPEC §10.2) and have no approval flow."""
    if len(data) > MAX_POLICY_BYTES:
        raise PolicyFileError(f"{source}: larger than {MAX_POLICY_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise PolicyFileError(f"{source}: not valid UTF-8 (byte {error.start})") from None

    try:
        raw = yaml.load(text, Loader=_PolicyYamlLoader)  # noqa: S506 - a SafeLoader subclass
    except yaml.YAMLError as error:
        raise PolicySyntaxError(f"{source}: {_format_yaml_error(error)}") from None
    if raw is None:
        raise PolicyValidationError(f"{source}: the policy is empty")
    if not isinstance(raw, dict):
        raise PolicyValidationError(f"{source}: the policy must be a mapping at the top level")

    try:
        document = PolicyDocument.model_validate(raw)
    except ValidationError as error:
        raise PolicyValidationError(
            f"{source}: invalid policy:\n{_format_validation_error(error)}"
        ) from None

    if known_tools is not None:
        unknown = sorted(
            {t for rule in document.rules for t in rule.tools if t != WILDCARD} - set(known_tools)
        )
        if unknown:
            raise PolicyValidationError(f"{source}: unknown tools: {', '.join(unknown)}")

    for rule in document.rules:
        # Approve rules cannot use "*", so every tool they cover is listed by name.
        reads = sorted(set(rule.tools) & set(read_only_tools))
        if rule.decision == "approve" and reads:
            raise PolicyValidationError(
                f"{source}: rule {rule.id!r} requires approval for read-only tools: "
                f"{', '.join(reads)}. Reads cannot be approved; use allow or deny."
            )

    return Policy(document=document, digest=hashlib.sha256(data).hexdigest(), source=source)


def load_policy_file(
    path: Path,
    *,
    known_tools: Collection[str] | None = None,
    read_only_tools: Collection[str] = (),
) -> Policy:
    source = str(path)
    # Windows reports opening a directory as "permission denied"; name the real problem.
    if path.is_dir():
        raise PolicyFileError(f"{source}: not a regular file")
    try:
        with path.open("rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise PolicyFileError(f"{source}: not a regular file")
            data = handle.read(MAX_POLICY_BYTES + 1)
    except FileNotFoundError:
        raise PolicyFileError(f"{source}: file not found") from None
    except IsADirectoryError:
        raise PolicyFileError(f"{source}: not a regular file") from None
    except PermissionError:
        raise PolicyFileError(f"{source}: permission denied") from None
    except OSError as error:
        raise PolicyFileError(f"{source}: cannot be read ({error.strerror})") from None
    return parse_policy(
        data, source=source, known_tools=known_tools, read_only_tools=read_only_tools
    )


def load_active_policy(
    *, known_tools: Collection[str] | None = None, read_only_tools: Collection[str] = ()
) -> Policy:
    """The policy named by ``SENTINEL_POLICY_FILE``. Raises if unset, missing or invalid.

    The backend passes its tool catalogue, so rules naming tools it does not offer are rejected.
    """
    try:
        settings = PolicySettings()
    except ValidationError:
        raise PolicyFileError("SENTINEL_POLICY_FILE is not set") from None
    return load_policy_file(settings.file, known_tools=known_tools, read_only_tools=read_only_tools)
