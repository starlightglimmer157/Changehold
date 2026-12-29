"""Policy loading and validation. Files live in pytest's tmp_path; the real policy is never read."""

import logging
from pathlib import Path

import pytest

from sentinel.policy.errors import (
    PolicyError,
    PolicyFileError,
    PolicySyntaxError,
    PolicyValidationError,
)
from sentinel.policy.loader import (
    MAX_POLICY_BYTES,
    load_active_policy,
    load_policy_file,
    parse_policy,
)

REPO_ROOT = Path(__file__).resolve().parents[3]

VALID = b"""\
version: 1
revision: r1
rules:
  - id: reads
    agents: [data-agent]
    tools: [postgres.read_customer]
    decision: allow
"""


def _rule(**overrides: str) -> str:
    fields = {
        "id": "r",
        "agents": "[data-agent]",
        "tools": "[postgres.read_customer]",
        "decision": "allow",
        **overrides,
    }
    body = "\n".join(f"    {k}: {v}" for k, v in fields.items() if v != "<omit>")
    return f"version: 1\nrevision: r1\nrules:\n  -\n{body}\n"


def _invalid(text: str | bytes) -> str:
    data = text.encode() if isinstance(text, str) else text
    with pytest.raises(PolicyValidationError) as caught:
        parse_policy(data)
    return str(caught.value)


# --- Valid documents --------------------------------------------------------------------------


def test_valid_policy_loads_with_revision_and_digest() -> None:
    policy = parse_policy(VALID, source="test.yaml")

    assert policy.revision == "r1"
    assert policy.source == "test.yaml"
    assert len(policy.digest) == 64
    assert policy.document.rules[0].decision == "allow"


def test_digest_changes_with_any_byte() -> None:
    assert parse_policy(VALID).digest != parse_policy(VALID + b"# comment\n").digest


def test_empty_rule_list_is_valid_and_denies_everything() -> None:
    assert parse_policy(b"version: 1\nrevision: r1\nrules: []\n").document.rules == ()


@pytest.mark.parametrize(
    ("field", "value"),
    [("agents", "{a: 1}"), ("tools", "postgres.read"), ("agents", "!!set {data-agent}")],
)
def test_sequences_must_be_yaml_lists(field: str, value: str) -> None:
    assert f"rules.0.{field}" in _invalid(_rule(**{field: value}))


def test_sample_policy_is_valid() -> None:
    policy = load_policy_file(REPO_ROOT / "examples" / "policies" / "sample.yaml")
    assert policy.revision.startswith("sample-")
    assert {r.decision for r in policy.document.rules} == {"allow", "approve", "deny"}


def test_loaded_policy_is_immutable() -> None:
    policy = parse_policy(VALID)
    with pytest.raises(ValueError, match="frozen"):
        policy.document.rules[0].decision = "deny"  # type: ignore[misc]
    # Nested sequences are tuples, so they cannot be widened in memory either.
    assert isinstance(policy.document.rules, tuple)
    assert isinstance(policy.document.rules[0].agents, tuple)
    assert isinstance(policy.document.rules[0].tools, tuple)
    with pytest.raises(AttributeError):
        policy.document.rules[0].agents.append("other")  # type: ignore[attr-defined]


# --- Files ------------------------------------------------------------------------------------


def test_file_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_bytes(VALID)
    assert load_policy_file(path).digest == parse_policy(VALID).digest


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PolicyFileError, match="file not found"):
        load_policy_file(tmp_path / "absent.yaml")


def test_directory_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(PolicyFileError, match="not a regular file"):
        load_policy_file(tmp_path)


def test_oversized_file_is_rejected_without_reading_it_all(tmp_path: Path) -> None:
    path = tmp_path / "big.yaml"
    path.write_bytes(VALID + b"#" * MAX_POLICY_BYTES)
    with pytest.raises(PolicyFileError, match="larger than"):
        load_policy_file(path)


@pytest.mark.parametrize(
    "data",
    [b"version: 1\nrevision: caf\xe9\n", b"\xff\xfeversion: 1", "versión: 1".encode("utf-16")],
)
def test_invalid_encoding(data: bytes) -> None:
    with pytest.raises(PolicyFileError, match="not valid UTF-8"):
        parse_policy(data)


def test_active_policy_requires_configuration() -> None:
    with pytest.raises(PolicyFileError, match="SENTINEL_POLICY_FILE is not set"):
        load_active_policy()


def test_active_policy_uses_the_configured_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "policy.yaml"
    path.write_bytes(VALID)
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(path))
    assert load_active_policy().source == str(path)


# --- YAML safety ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "document",
    [
        "!!python/object/apply:os.system ['echo pwned']",
        "version: !!python/object/apply:os.getcwd []",
        "revision: !!python/name:os.system",
        "x: !!python/object/new:subprocess.Popen [['echo']]",
        "x: !custom_tag value",
    ],
)
def test_yaml_code_execution_tags_are_rejected(document: str) -> None:
    with pytest.raises(PolicySyntaxError):
        parse_policy(document.encode())


def test_yaml_cannot_run_code(tmp_path: Path) -> None:
    marker = tmp_path / "pwned"
    payload = (
        "!!python/object/apply:pathlib.Path.touch"
        f" [!!python/object/apply:pathlib.Path ['{marker.as_posix()}']]"
    )
    with pytest.raises(PolicySyntaxError):
        parse_policy(payload.encode())
    assert not marker.exists()


def test_aliases_are_rejected() -> None:
    document = b"""\
version: 1
revision: r1
rules:
  - id: a
    agents: &everyone [data-agent]
    tools: [postgres.read_customer]
    decision: allow
  - id: b
    agents: *everyone
    tools: [postgres.update_customer]
    decision: approve
"""
    with pytest.raises(PolicySyntaxError, match="aliases are not allowed"):
        parse_policy(document)


def test_billion_laughs_is_rejected_quickly() -> None:
    lines = ['a0: &a0 ["x","x","x","x","x","x","x","x","x"]']
    lines += [f"a{i}: &a{i} [*a{i - 1},*a{i - 1},*a{i - 1},*a{i - 1}]" for i in range(1, 12)]
    with pytest.raises(PolicySyntaxError):
        parse_policy("\n".join(lines).encode())


def test_duplicate_keys_are_rejected() -> None:
    # PyYAML would otherwise keep the last value silently, here turning deny into allow.
    document = _rule(decision="deny") + "    decision: allow\n"
    with pytest.raises(PolicySyntaxError, match="duplicate key 'decision'"):
        parse_policy(document.encode())


def test_multiple_documents_are_rejected() -> None:
    with pytest.raises(PolicySyntaxError):
        parse_policy(VALID + b"---\nversion: 1\n")


@pytest.mark.parametrize("document", [b"rules: [", b"version: 1\n  bad: indent", b"\t- x", b"{{"])
def test_malformed_yaml(document: bytes) -> None:
    with pytest.raises(PolicySyntaxError, match="line"):
        parse_policy(document)


def test_syntax_errors_do_not_quote_the_document() -> None:
    secret_looking = "sgat_" + "Q" * 43
    with pytest.raises(PolicySyntaxError) as caught:
        parse_policy(f"revision: {secret_looking}\nrules: [\n".encode())
    assert secret_looking not in str(caught.value)


# --- Schema -----------------------------------------------------------------------------------


@pytest.mark.parametrize("document", ["", "   \n", "# only a comment\n", "~\n", "null\n"])
def test_empty_documents(document: str) -> None:
    assert "empty" in _invalid(document)


@pytest.mark.parametrize("document", ["- a\n- b\n", "just text\n", "42\n"])
def test_top_level_must_be_a_mapping(document: str) -> None:
    assert "mapping" in _invalid(document)


def test_unknown_top_level_field() -> None:
    assert "extra" in _invalid(VALID.decode() + "default: allow\n").lower()


def test_unknown_rule_field() -> None:
    message = _invalid(_rule(arguments="{limit: 10}"))
    assert "rules.0.arguments" in message


@pytest.mark.parametrize("field", ["id", "agents", "tools", "decision"])
def test_missing_rule_field(field: str) -> None:
    assert f"rules.0.{field}" in _invalid(_rule(**{field: "<omit>"}))


@pytest.mark.parametrize("field", ["version", "revision", "rules"])
def test_missing_top_level_field(field: str) -> None:
    lines = [line for line in VALID.decode().splitlines(keepends=True)]
    if field == "rules":
        text = "version: 1\nrevision: r1\n"
    else:
        text = "".join(line for line in lines if not line.startswith(field))
    assert field in _invalid(text)


@pytest.mark.parametrize("version", ["2", "0", "'1'", "true", "1.0", "v1", "[1]"])
def test_unsupported_or_mistyped_versions(version: str) -> None:
    assert "version" in _invalid(VALID.decode().replace("version: 1", f"version: {version}"))


@pytest.mark.parametrize("decision", ["Allow", "DENY", "permit", "yes", "true", "''", "[allow]"])
def test_invalid_decisions(decision: str) -> None:
    assert "rules.0.decision" in _invalid(_rule(decision=decision))


def test_duplicate_rule_ids() -> None:
    doubled = VALID.decode() + (
        "  - id: reads\n    agents: [ops-agent]\n    tools: [filesystem.read]\n    decision: deny\n"
    )
    assert "duplicate rule id 'reads'" in _invalid(doubled)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("agents", "data-agent"),  # a string, not a list
        ("agents", "[]"),
        ("agents", "[42]"),
        ("agents", "[yes]"),  # YAML boolean, not the name "yes"
        ("agents", "['']"),
        ("agents", "[Data-Agent]"),
        ("agents", "[data-agent, data-agent]"),
        ("agents", "['data-*']"),  # partial wildcards are not supported
        ("tools", "[]"),
        ("tools", "[read_customer]"),  # no connector prefix
        ("tools", "[Postgres.read]"),
        ("tools", "['postgres.*']"),
        ("tools", "[postgres.read, postgres.read]"),
        ("tools", "[' postgres.read']"),
        ("id", "''"),
        ("id", "Has Space"),
        ("id", "42"),
        ("description", "''"),
    ],
)
def test_invalid_rule_values(field: str, value: str) -> None:
    assert f"rules.0.{field}" in _invalid(_rule(**{field: value}))


@pytest.mark.parametrize("revision", ["''", "1", "true", "2026-12-30", "has space", "x" * 65])
def test_invalid_revisions(revision: str) -> None:
    # Unquoted 1, true and dates are YAML numbers, booleans and dates: never silently strings.
    assert "revision" in _invalid(VALID.decode().replace("revision: r1", f"revision: {revision}"))


@pytest.mark.parametrize(
    ("agents", "tools"), [('["*"]', "[postgres.read]"), ("[data-agent]", '["*"]')]
)
@pytest.mark.parametrize("decision", ["allow", "approve"])
def test_wildcards_cannot_grant(agents: str, tools: str, decision: str) -> None:
    assert "only in deny rules" in _invalid(_rule(agents=agents, tools=tools, decision=decision))


def test_wildcard_must_stand_alone() -> None:
    message = _invalid(_rule(agents='["*", data-agent]', decision="deny"))
    assert "must be the only entry" in message


def test_validation_errors_do_not_echo_values() -> None:
    secret_looking = "sgat_" + "Q" * 43
    message = _invalid(_rule(id=secret_looking))
    assert secret_looking not in message


def test_unknown_tools_are_rejected_when_the_catalogue_is_known() -> None:
    with pytest.raises(PolicyValidationError, match="unknown tools: postgres.read_customer"):
        parse_policy(VALID, known_tools={"postgres.update_customer"})
    assert parse_policy(VALID, known_tools={"postgres.read_customer"})


def test_all_policy_errors_share_a_base_class() -> None:
    for error in (PolicyFileError, PolicySyntaxError, PolicyValidationError):
        assert issubclass(error, PolicyError)


def test_loading_does_not_log_policy_contents(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    parse_policy(VALID)
    with pytest.raises(PolicyError):
        parse_policy(b"revision: hidden-value\nrules: [")
    assert "hidden-value" not in caplog.text
