"""jwt_tool — offline generation modes whose exit code lies.

Only ``-X a`` (alg=none variants) and ``-X i`` (JWK injection) are parsed.
The tool exits 1 even after successful generation, but this parser sees only
text: it validates each token's header/payload and records the generated token
in ``context["tampered"]`` for the dependent action.  Original tokens and
decoded claims are never copied into dead letters.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import shlex

from . import Parser, json_loads, register

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_TOKEN_LINE = re.compile(
    r"(?:\[\+\]\s+)?([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)")


def _mode(action: dict) -> str | None:
    # The engine passes the typed params alongside the synthetic command, and
    # the real argv is rendered by the kernel. Reading the param directly is
    # what makes the production path work; the argv branch below stays for a
    # transcript that carries the real command line.
    mode = action.get("mode")
    if mode in {"a", "i"}:
        return mode
    try:
        argv = shlex.split(str(action.get("cmd") or ""))
    except ValueError:
        return None
    if not argv or argv[0] != "jwt_tool":
        return None
    positional: list[str] = []
    mode = None
    index = 1
    while index < len(argv):
        arg = argv[index]
        if arg in ("-b", "--bare"):
            index += 1
        elif arg in ("-X", "--exploit") and index + 1 < len(argv) and mode is None:
            mode = argv[index + 1]
            index += 2
        elif arg.startswith("-"):
            return None
        else:
            positional.append(arg)
            index += 1
    return mode if len(positional) == 1 and mode in {"a", "i"} else None


def _generated(text: str, mode: str) -> list[str]:
    tokens: list[str] = []
    for raw in _ANSI.sub("", text or "").splitlines():
        line = raw.strip()
        if len(line) > 8200:
            continue
        match = _TOKEN_LINE.fullmatch(line)
        if not match:
            continue
        token = match.group(1)
        try:
            header, payload, signature = token.split(".")
            head = json_loads(base64.urlsafe_b64decode(
                header + "=" * (-len(header) % 4)))
            claims = json_loads(base64.urlsafe_b64decode(
                payload + "=" * (-len(payload) % 4)))
            if not isinstance(head, dict) or not isinstance(claims, dict):
                continue
            if mode == "a" and (str(head.get("alg")).lower() != "none" or signature):
                continue
            if mode == "i" and (not signature or not isinstance(head.get("jwk"), dict)):
                continue
        except (ValueError, UnicodeError, binascii.Error):
            continue
        if token not in tokens:
            tokens.append(token)
    return tokens


@register
class JwtToolParser(Parser):
    tool = "jwt_tool"

    def _parse(self, stdout, stderr, action):
        mode = _mode(action)
        if not mode:
            return self._result(
                "jwt_tool: unsupported output mode",
                dead_letter=["No offline generation contract for this invocation"],
            )
        tokens = _generated(stdout, mode)
        context = {"tampered": tokens[0]} if mode == "a" and tokens else {}
        return self._result(
            f"jwt_tool: {len(tokens)} generated token(s)",
            context=context,
            dead_letter=[] if tokens else ["No valid generated JWT"],
        )
