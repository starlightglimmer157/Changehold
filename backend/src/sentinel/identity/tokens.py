"""Agent token format, generation and digest.

Format: ``sgat_`` followed by 32 random bytes as unpadded base64url (43 characters), giving 256
bits of entropy from the operating system's CSPRNG (``secrets``). The database stores only
``token_digest(token)``.
"""

import base64
import hashlib
import re
import secrets

TOKEN_PREFIX = "sgat_"  # noqa: S105 - a public format marker, not a secret
TOKEN_RANDOM_BYTES = 32
_BODY_LENGTH = 43  # base64url of 32 bytes, without padding
TOKEN_LENGTH = len(TOKEN_PREFIX) + _BODY_LENGTH
# 256 bits fill 42 characters (252 bits) plus 4 bits of the last one, whose 2 low bits are
# always zero. Only these 16 characters can end a genuine token.
_TOKEN_PATTERN = re.compile(r"sgat_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")


def generate_token() -> str:
    body = base64.urlsafe_b64encode(secrets.token_bytes(TOKEN_RANDOM_BYTES)).rstrip(b"=")
    return TOKEN_PREFIX + body.decode("ascii")


def is_well_formed(token: str) -> bool:
    """Exact format check. Runs before any database work, so junk never reaches a query."""
    return len(token) == TOKEN_LENGTH and _TOKEN_PATTERN.fullmatch(token) is not None


def token_digest(token: str) -> bytes:
    """SHA-256 of the token's UTF-8 bytes: 32 bytes, matching the B1 schema."""
    return hashlib.sha256(token.encode("utf-8")).digest()
