import base64
import hashlib
import inspect
import math
import secrets
from collections import Counter
from uuid import uuid4

import pytest

from sentinel.identity import tokens
from sentinel.identity.authentication import RejectionAuditLimiter
from sentinel.identity.tokens import (
    TOKEN_LENGTH,
    TOKEN_PREFIX,
    generate_token,
    is_well_formed,
    token_digest,
)


def test_tokens_use_the_secrets_module_not_random() -> None:
    source = inspect.getsource(tokens)
    assert "secrets.token_bytes" in source
    assert "import random" not in source and "from random" not in source


def test_token_format_and_entropy() -> None:
    token = generate_token()

    assert token.startswith(TOKEN_PREFIX)
    assert len(token) == TOKEN_LENGTH == 48
    body = token.removeprefix(TOKEN_PREFIX)
    decoded = base64.urlsafe_b64decode(body + "=")
    assert len(decoded) == 32  # 256 bits
    assert is_well_formed(token)


def test_tokens_are_unique_and_unbiased() -> None:
    issued = [generate_token() for _ in range(2000)]
    assert len(set(issued)) == len(issued)

    # Crude sanity check on the random bytes: every byte value appears, none dominates.
    counts = Counter(
        b for t in issued for b in base64.urlsafe_b64decode(t.removeprefix(TOKEN_PREFIX) + "=")
    )
    assert len(counts) == 256
    expected = 2000 * 32 / 256
    assert max(counts.values()) < expected + 6 * math.sqrt(expected)


@pytest.mark.parametrize(
    "candidate",
    [
        "",
        "sgat_",
        "Bearer " + "x" * 40,
        "sgat_" + "A" * 42,  # too short
        "sgat_" + "A" * 44,  # too long
        "sgat_" + "A" * 42 + "B",  # last char has non-zero padding bits: not a genuine token
        "sgat_" + "A" * 41 + "+A",  # standard base64 alphabet
        "sgat_" + "A" * 41 + "=A",
        "SGAT_" + "A" * 43,
        "xxxx_" + "A" * 43,
        "sgat_" + "A" * 42 + "A\n",
        "sgat_" + "Ａ" * 43,  # full-width letters: non-ASCII
        " sgat_" + "A" * 43,
    ],
)
def test_malformed_tokens_are_rejected(candidate: str) -> None:
    assert not is_well_formed(candidate)


def test_every_generated_token_is_well_formed() -> None:
    assert all(is_well_formed(generate_token()) for _ in range(5000))


def test_digest_is_sha256_of_the_token() -> None:
    token = generate_token()
    assert token_digest(token) == hashlib.sha256(token.encode()).digest()
    assert len(token_digest(token)) == 32


def test_digest_differs_for_one_character_change() -> None:
    token = generate_token()
    other = token[:-2] + ("B" if token[-2] != "B" else "C") + token[-1]
    assert token_digest(token) != token_digest(other)


def test_rejection_limiter_allows_one_event_per_window() -> None:
    limiter = RejectionAuditLimiter(window_seconds=60)
    token_id = uuid4()

    assert limiter.allow(token_id)
    assert not limiter.allow(token_id)
    assert limiter.allow(uuid4())


def test_rejection_limiter_memory_is_bounded() -> None:
    limiter = RejectionAuditLimiter(window_seconds=60, max_tracked=10)
    allowed = sum(limiter.allow(uuid4()) for _ in range(100))

    assert allowed == 10
    assert len(limiter._last) <= 10


def test_secrets_in_tests_are_not_tokens() -> None:
    # Guard for the leak tests: a random hex string must not pass as a token.
    assert not is_well_formed(secrets.token_hex(24))
