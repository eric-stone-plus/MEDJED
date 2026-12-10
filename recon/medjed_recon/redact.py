"""Redaction for anything that enters persisted recon state.

State is a target-data record, not a secret store. Credential-shaped material
is replaced with a short digest marker before it reaches a fact, a finding, an
observation summary, a denial reason or an event. The engine never stores raw
stdout/stderr, so this module is the last line of defence for the values it does
keep.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import urlsplit

REDACTION_LIMIT = 500

_AUTH_HEADER = re.compile(
    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key)"
    r"\s*:\s*[^\r\n]+"
)
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s]+@")
_URL_QUERY_SECRET = re.compile(
    r"(?i)([?&#](?:password|passwd|pwd|token|access_token|refresh_token|"
    r"auth_token|id_token|api[_-]?key|apikey|key|secret|client_secret|session|"
    r"auth|authorization|sig|signature|x-amz-signature|x-amz-credential|"
    r"x-amz-security-token|code)=)[^&#\s]+"
)
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")
# Any angle-bracketed token is a placeholder, not a value. Rule keys are
# validated to the stricter form, but a context value from another producer
# must not be mistaken for a real credential.
_PLACEHOLDER = re.compile(r"^<[^<>]+>$")

_SECRET_KEYS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "token",
        "access_token",
        "refresh_token",
        "auth_token",
        "id_token",
        "password",
        "passwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "x-api-key",
        "credential",
        "credentials",
        "private_key",
        "session",
        "sig",
        "signature",
        "x-amz-signature",
        "x-amz-credential",
        "x-amz-security-token",
        "key",
        "code",
    }
)


def text(value: object, limit: int = REDACTION_LIMIT) -> str:
    """Redact headers, URL userinfo and bearer/JWT values, then truncate."""
    result = str(value or "")
    result = _AUTH_HEADER.sub(lambda match: f"{match.group(1)}: <redacted>", result)
    result = _URL_USERINFO.sub(r"\1<redacted>@", result)
    result = _URL_QUERY_SECRET.sub(r"\1<redacted>", result)
    result = _BEARER.sub("Bearer <redacted>", result)
    result = _JWT.sub("<redacted-jwt>", result)
    return result[:limit]


def facts(value: object, key: str = "", keep_jwt: bool = True) -> Any:
    """Copy a JSON value, replacing credential-shaped material with a digest."""
    if isinstance(value, dict):
        return {str(name): facts(item, str(name), keep_jwt) for name, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [facts(item, key, keep_jwt) for item in value]
    if isinstance(value, str):
        if keep_jwt and _JWT.fullmatch(value.strip()):
            # A token the target issued is the input of the JWT chain. The
            # state is 0600 target data, and reports and events still redact
            # it through text(); a digest here would make the chain unusable.
            return value
        lowered = key.lower()
        if (
            lowered in _SECRET_KEYS
            or _BEARER.search(value)
            or "authorization:" in value.lower()
            or "cookie:" in value.lower()
        ):
            digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
            return f"<redacted:{digest}>"
        return text(value, 2000)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return text(value, 2000)


def url(value: str, limit: int = 2048) -> str:
    """Drop URL userinfo before a URL enters persisted state."""
    raw = str(value or "").strip()
    try:
        split = urlsplit(raw)
    except ValueError:
        return text(raw, limit)
    if not split.username and not split.password:
        return text(raw, limit)
    try:
        port = split.port
    except ValueError:
        port = None
    host = (split.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    if port:
        host = f"{host}:{port}"
    path = split.path or "/"
    query = f"?{split.query}" if split.query else ""
    # The rebuilt URL still carries its query, and a query token is exactly
    # what this module exists to remove. The userinfo branch must not skip the
    # redaction the no-userinfo branch gets.
    return text(f"{split.scheme.lower()}://{host}{path}{query}", limit)


def unusable(value: object) -> bool:
    """True when a requirement is absent, a ``<name>`` placeholder, or redacted."""
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    return not stripped or bool(_PLACEHOLDER.match(stripped)) or stripped.startswith("<redacted")


def target_digest(value: object) -> str:
    """Digest the raw target so resume can compare it without storing it."""
    return hashlib.sha256(str(value or "").encode("utf-8")).hexdigest()
