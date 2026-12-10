"""curl — the probe modes whose response is the oracle.

A plain ``curl`` fetch is a body with no structure, so it falls through to a
dead letter.  The parser selects a mode from the invocation (``cmd``/``url``),
never from the body alone, and reads the corresponding evidence:

* ``robots.txt`` — Disallow paths and Crawl-delay;
* IMDS through an SSRF point — a known metadata key listing;
* SSTI — the arithmetic product of the injected expression;
* command injection — the shell-arithmetic marker;
* CORS — the injected Origin echoed with credentials allowed;
* CRLF — the injected header standing alone in the response header block;
* CSRF — a state-changing form with no token and a SameSite=None cookie.

A body is never header evidence: header modes require a response block that
opens with ``HTTP/`` and ends at the first blank line.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import unquote, urlparse

from . import Parser, register

_IMDS_KEYS = frozenset({
    "ami-id", "ami-launch-index", "ami-manifest-path", "block-device-mapping",
    "events", "hostname", "iam", "identity-credentials", "instance-action",
    "instance-id", "instance-life-cycle", "instance-type", "local-hostname",
    "local-ipv4", "mac", "metrics", "network", "placement", "profile",
    "public-hostname", "public-ipv4", "public-keys", "reservation-id",
    "security-groups", "services",
})
_IMDS_MIN_HITS = 3
_IMDS_HOSTS = (
    "169.254.169.254", "100.100.100.200", "168.63.129.16",
    "fd00:ec2::254", "metadata.google.internal",
)

_SSTI_EXPR = "1337*1337"
_SSTI_PRODUCT = "1787569"
_SSTI_RE = re.compile(rf"(?<!\d){_SSTI_PRODUCT}(?!\d)")
_CMDI_EXPR = "1339*1339"
_CMDI_MARKER = "1792921"
_CMDI_RE = re.compile(rf"(?<!\d){_CMDI_MARKER}(?!\d)")

_CORS_ORIGIN = "https://cors-probe.invalid"
_CRLF_HEADER = "X-Crlf-Split-Marker"
_CRLF_SENTINEL = "crlf-split-sentinel"
_CRLF_TOKEN = "%0d%0a" + _CRLF_HEADER

_CSRF_MARKER = "X-Form-Protection-Audit: passive-form-audit"
_CSRF_STATE_CHANGING = frozenset({"post", "put", "delete"})
_CSRF_READ_ONLY = frozenset({"get", ""})
_CSRF_TOKEN_MARKERS = (
    "csrf", "xsrf", "token", "nonce", "authenticity", "requestverification",
    "auth_key", "authkey", "antiforgery", "anti_forgery", "anti-forgery",
    "formkey", "form_key",
)

_CANARY_TOKENS = frozenset({
    "admin", "backup", "config", "secret", "private", "internal", "debug",
    "test", "dev", "staging", "old", "tmp", "sql", "dump", "git", "env",
    "phpmyadmin", "server-status", "status", "actuator", "manager",
})
_CANARY_CAP = 512


def _headers(text: str):
    lines = (text or "").replace("\r\n", "\n").split("\n")
    if not lines or not lines[0].startswith("HTTP/"):
        return None
    end = next((index for index, line in enumerate(lines[1:], 1)
                if not line.strip()), None)
    fields: dict[str, list[str]] = {}
    for line in lines[1:] if end is None else lines[1:end]:
        name, separator, value = line.partition(":")
        if separator:
            fields.setdefault(name.strip().lower(), []).append(value.strip())
    return fields


def _body(text: str) -> str:
    lines = (text or "").replace("\r\n", "\n").split("\n")
    if not lines or not lines[0].startswith("HTTP/"):
        return ""
    end = next((index for index, line in enumerate(lines[1:], 1)
                if not line.strip()), None)
    return "\n".join(lines[end + 1:]) if end is not None else ""


def _cookie_samesite(value: str):
    parts = [part.strip() for part in str(value or "").split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts else ""
    samesite: list[str] = []
    secure = False
    for attribute in parts[1:]:
        key, _, raw = attribute.partition("=")
        lowered = key.strip().lower()
        if lowered == "samesite":
            samesite.append(raw.strip().lower())
        elif lowered == "secure":
            secure = True
    return name, samesite, secure


def _parse_robots(text: str):
    paths: list[str] = []
    delay = None
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field, _, value = line.partition(":")
        field = field.strip().lower()
        value = value.strip()
        if field == "disallow" and value:
            paths.append(value if value.startswith("/") else "/" + value)
        elif field == "crawl-delay" and delay is None:
            try:
                delay = float(value)
            except ValueError:
                pass
    return paths, delay


def _canary_hit(path: str) -> bool:
    text = unquote(str(path or "")).replace("\\", "/")
    segments: list[str] = []
    for segment in text.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    parts = {part for part in re.split(r"[/\-_.?]", "/".join(segments).lower())
             if part}
    return any(part in _CANARY_TOKENS for part in parts)


class _FormFacts(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.token_names: list[str] = []
        self.ambiguous: list[str] = []
        self._open = 0

    def handle_starttag(self, tag, attrs):
        if tag == "form":
            self._open += 1
            if self._open > 1:
                self.ambiguous.append("a <form> nested inside a <form>")
            self.forms.append({"method": self._method(attrs), "closed": False})
        elif tag == "input":
            self._collect(attrs, ("name", "id"))
        elif tag == "meta":
            self._collect(attrs, ("name",))

    def handle_endtag(self, tag):
        if tag != "form":
            return
        if not self._open:
            self.ambiguous.append("a </form> with no <form> open")
            return
        self._open -= 1
        for form in reversed(self.forms):
            if not form["closed"]:
                form["closed"] = True
                break

    def _method(self, attrs):
        values = [value for key, value in attrs if key == "method"]
        if not values:
            return ""
        if len(values) > 1:
            self.ambiguous.append("a repeated method attribute on one <form>")
            return None
        raw = values[0]
        if raw is None:
            self.ambiguous.append("a method attribute with no value")
            return None
        text = str(raw).strip().lower()
        if text in _CSRF_STATE_CHANGING or text in _CSRF_READ_ONLY:
            return text
        self.ambiguous.append(f"a method this reader does not interpret ({text!r})")
        return None

    def _collect(self, attrs, keys):
        for key, value in attrs:
            if key not in keys or not value:
                continue
            text = str(value).strip()
            if any(marker in text.lower() for marker in _CSRF_TOKEN_MARKERS):
                self.token_names.append(text)


def _csrf_page(body: str):
    facts = _FormFacts()
    try:
        facts.feed(body)
        facts.close()
    except Exception:
        return None
    return facts


@register
class CurlParser(Parser):
    tool = "curl"

    def _parse(self, stdout, stderr, action):
        url = str(action.get("url") or "")
        cmd = str(action.get("cmd") or "")

        if url.rstrip("/").lower().endswith("/robots.txt"):
            return self._robots(stdout, url)
        if any(host in f"{cmd} {url}" for host in _IMDS_HOSTS):
            return self._imds(stdout, stderr, action)
        if _SSTI_EXPR in cmd:
            return self._ssti(stdout, stderr, action)
        if _CMDI_EXPR in cmd:
            return self._cmdi(stdout, stderr, action)
        if _CORS_ORIGIN in cmd:
            return self._cors(stdout, action)
        if _CRLF_TOKEN in cmd:
            return self._crlf(stdout, action)
        if _CSRF_MARKER in cmd:
            return self._csrf(stdout, action)

        lines = stdout.splitlines() if stdout else []
        return self._result(
            f"curl: {len(lines)} lines (no structured parser for this target shape)",
            dead_letter=[stdout[:2000]] if stdout else [],
        )

    # -- robots -------------------------------------------------------
    def _robots(self, stdout, url):
        body = stdout or ""
        try:
            parts = urlparse(url)
            base = f"{parts.scheme}://{parts.netloc}"
            host = (parts.hostname or "").lower()
        except ValueError:
            return self._result(
                "curl robots.txt: unparseable robots URL — robots state UNKNOWN",
                dead_letter=[body[:2000]] if body else [],
            )
        if body.lstrip().lower().startswith("<"):
            return self._result(
                "curl robots.txt: HTML body (404/block page) — robots state UNKNOWN"
            )
        paths, delay = _parse_robots(body)
        canaries = [path for path in paths if _canary_hit(path)]
        others = [path for path in paths if path not in set(canaries)]
        ordered = canaries + others
        asset = self._asset("url", base, {
            "robots_host": host,
            "canary_paths": ordered[:_CANARY_CAP],
            "crawl_delay": delay,
        })
        summary = (f"curl robots.txt: {len(paths)} disallow, "
                   f"{len(canaries)} canary-shaped, crawl-delay={delay}")
        if len(paths) > _CANARY_CAP:
            summary += (f" — canary_paths truncated to {_CANARY_CAP} "
                        f"of {len(paths)}")
        return self._result(summary, assets=[asset])

    # -- IMDS ---------------------------------------------------------
    def _imds(self, stdout, stderr, action):
        body = stdout or ""
        cmd = str(action.get("cmd") or "")
        url = str(action.get("url") or "")
        if "{ssrf_url}" not in cmd:
            return self._result(
                "curl IMDS: direct probe of THIS host's metadata endpoint — "
                "an execution-environment fact, not target evidence",
                dead_letter=[body[:2000]] if body else [],
            )
        tokens = {line.strip().rstrip("/") for line in body.splitlines()
                  if line.strip()}
        hits = sorted(tokens & _IMDS_KEYS)
        if len(hits) >= _IMDS_MIN_HITS:
            if not url:
                return self._result(
                    "curl IMDS via SSRF: metadata listing echoed but the action "
                    "carries no observation URL — no finding minted",
                    dead_letter=[body[:2000]],
                )
            return self._result(
                f"curl IMDS via SSRF: cloud metadata echoed through the "
                f"injection point ({len(hits)} known keys)",
                findings=[self._finding(
                    "ssrf.cloud_imds",
                    "cloud metadata reachable through an SSRF injection point",
                    url=url,
                    severity="high",
                    extra={"imds_keys": len(hits), "keys": hits},
                )],
            )
        if body.lstrip().lower().startswith("<"):
            return self._result(
                "curl IMDS via SSRF: HTML body (404/block page) — no metadata reached",
                dead_letter=[body[:2000]],
            )
        if not body.strip():
            detail = (stderr or "").strip().splitlines()
            return self._result(
                "curl IMDS via SSRF: empty body — the injection point returned "
                "nothing" + (f" ({detail[-1][:120]})" if detail else ""),
                dead_letter=[(stderr or "")[:2000]] if stderr else [],
            )
        return self._result(
            "curl IMDS via SSRF: unrecognised body — no metadata key listing",
            dead_letter=[body[:2000]],
        )

    # -- SSTI ---------------------------------------------------------
    def _ssti(self, stdout, stderr, action):
        body = stdout or ""
        url = str(action.get("url") or "")
        if _SSTI_RE.search(body):
            if not url:
                return self._result(
                    f"curl SSTI: product {_SSTI_PRODUCT} echoed but the action "
                    "carries no observation URL — no finding minted",
                    dead_letter=[body[:2000]],
                )
            return self._result(
                f"curl SSTI: template expression evaluated server-side — the "
                f"response carries {_SSTI_PRODUCT}",
                findings=[self._finding(
                    "ssti.suspected",
                    "server-side template expression evaluated "
                    "(arithmetic sentinel echoed)",
                    url=url,
                    severity="high",
                    extra={"ssti_expr": _SSTI_EXPR,
                           "ssti_product": _SSTI_PRODUCT},
                )],
            )
        if not body.strip():
            detail = (stderr or "").strip().splitlines()
            return self._result(
                "curl SSTI: empty body — the probe returned nothing"
                + (f" ({detail[-1][:120]})" if detail else ""),
                dead_letter=[(stderr or "")[:2000]] if stderr else [],
            )
        return self._result(
            f"curl SSTI: no evaluated product ({_SSTI_PRODUCT}) in the response",
            dead_letter=[body[:2000]],
        )

    # -- command injection --------------------------------------------
    def _cmdi(self, stdout, stderr, action):
        body = stdout or ""
        url = str(action.get("url") or "")
        if _CMDI_RE.search(body):
            if not url:
                return self._result(
                    "curl CMDI: shell marker echoed but the action carries no "
                    "observation URL — no finding minted",
                    dead_letter=[body[:2000]],
                )
            return self._result(
                "curl CMDI: shell arithmetic evaluated — command injection "
                f"confirmed ({_CMDI_MARKER})",
                findings=[self._finding(
                    "rce",
                    "command injection confirmed (shell arithmetic echoed)",
                    url=url,
                    severity="critical",
                    extra={"cmdi_expr": _CMDI_EXPR, "cmdi_marker": _CMDI_MARKER},
                )],
            )
        if not body.strip():
            detail = (stderr or "").strip().splitlines()
            return self._result(
                "curl CMDI: empty body — the probe returned nothing"
                + (f" ({detail[-1][:120]})" if detail else ""),
                dead_letter=[(stderr or "")[:2000]] if stderr else [],
            )
        return self._result(
            f"curl CMDI: no shell marker ({_CMDI_MARKER}) in the response",
            dead_letter=[body[:2000]],
        )

    # -- CORS ---------------------------------------------------------
    def _cors(self, stdout, action):
        stream = stdout or ""
        url = str(action.get("url") or "")
        fields = _headers(stream)
        if fields is None:
            return self._result(
                "curl CORS: no response-header block on stdout — a body is "
                "never header evidence",
                dead_letter=[stream[:2000]] if stream else [],
            )
        acao = fields.get("access-control-allow-origin", [])
        acac = fields.get("access-control-allow-credentials", [])
        if acao == [_CORS_ORIGIN] and acac == ["true"]:
            if not url:
                return self._result(
                    "curl CORS: credentialed reflection observed but the action "
                    "carries no observation URL — no finding minted",
                    dead_letter=[stream[:2000]],
                )
            return self._result(
                "curl CORS: credentialed cross-origin reflection — the injected "
                "origin is echoed and credentials are allowed",
                findings=[self._finding(
                    "misconfig.cors",
                    "credentialed CORS origin reflection (injected Origin "
                    "echoed with Allow-Credentials: true)",
                    url=url,
                    severity="high",
                    extra={"cors_origin": _CORS_ORIGIN,
                           "cors_credentials": "true"},
                )],
            )
        if not acao:
            summary = ("curl CORS: no Access-Control-Allow-Origin in the response "
                       "header block")
        elif acao == ["*"]:
            summary = "curl CORS: Access-Control-Allow-Origin is the wildcard *"
        elif acao != [_CORS_ORIGIN]:
            summary = (f"curl CORS: Access-Control-Allow-Origin is "
                       f"{', '.join(acao)} — not the injected origin")
        else:
            summary = (f"curl CORS: injected origin reflected but "
                       f"Allow-Credentials is {', '.join(acac) or 'absent'}")
        return self._result(summary)

    # -- CRLF ---------------------------------------------------------
    def _crlf(self, stdout, action):
        stream = stdout or ""
        url = str(action.get("url") or "")
        fields = _headers(stream)
        if fields is None:
            return self._result(
                "curl CRLF: no response-header block on stdout — a body is "
                "never header evidence",
                dead_letter=[stream[:2000]] if stream else [],
            )
        injected = fields.get(_CRLF_HEADER.lower(), [])
        if injected == [_CRLF_SENTINEL]:
            if not url:
                return self._result(
                    "curl CRLF: header split observed but the action carries no "
                    "observation URL — no finding minted",
                    dead_letter=[stream[:2000]],
                )
            return self._result(
                "curl CRLF: HTTP response splitting confirmed — the injected "
                "header stands alone in the response block",
                findings=[self._finding(
                    "crlf.injection",
                    "HTTP response splitting (injected header reflected into "
                    "the response header block)",
                    url=url,
                    severity="high",
                    extra={"crlf_header": _CRLF_HEADER,
                           "crlf_value": _CRLF_SENTINEL},
                )],
            )
        if not injected:
            summary = f"curl CRLF: no {_CRLF_HEADER} in the response header block"
        elif len(injected) > 1:
            summary = (f"curl CRLF: {_CRLF_HEADER} appears {len(injected)} times "
                       "— ambiguous, refused")
        else:
            summary = (f"curl CRLF: {_CRLF_HEADER} carries "
                       f"{injected[0]!r}, not the sentinel")
        return self._result(summary)

    # -- CSRF ---------------------------------------------------------
    def _csrf(self, stdout, action):
        stream = stdout or ""
        url = str(action.get("url") or "")
        fields = _headers(stream)
        if fields is None:
            return self._result(
                "curl CSRF: no response-header block on stdout — the cookie "
                "conjunct cannot be established; a body is never header evidence",
                dead_letter=[stream[:2000]] if stream else [],
            )
        page = _body(stream)
        if not page.strip():
            return self._result(
                "curl CSRF: no HTML body after the header block — nothing to walk",
                dead_letter=[stream[:2000]],
            )
        facts = _csrf_page(page)
        if facts is None:
            return self._result(
                "curl CSRF: the HTML could not be parsed — refused",
                dead_letter=[stream[:2000]],
            )
        if facts.ambiguous:
            return self._result(
                "curl CSRF: ambiguous markup — " + "; ".join(facts.ambiguous[:4]),
                dead_letter=[stream[:2000]],
            )
        state_changing = [form for form in facts.forms
                          if form["method"] in _CSRF_STATE_CHANGING]
        if not facts.forms:
            return self._result("curl CSRF: no <form> in the page")
        if not state_changing:
            return self._result(
                f"curl CSRF: no state-changing form — the page's {len(facts.forms)} "
                "<form> element(s) submit a query"
            )
        if len(state_changing) > 1:
            return self._result(
                f"curl CSRF: {len(state_changing)} state-changing forms — "
                "cannot attribute which is unprotected",
                dead_letter=[stream[:2000]],
            )
        form = state_changing[0]
        if not form["closed"]:
            return self._result(
                "curl CSRF: the state-changing <form> is never closed — "
                "truncated page, refused",
                dead_letter=[stream[:2000]],
            )
        if facts.token_names:
            return self._result(
                "curl CSRF: an anti-CSRF token is present "
                f"({', '.join(sorted(set(facts.token_names))[:4])})"
            )
        cookies = fields.get("set-cookie", [])
        if not cookies:
            return self._result(
                "curl CSRF: the response sets no cookie — no ambient auth to ride"
            )
        parsed = [_cookie_samesite(cookie) for cookie in cookies]
        cross_site = [(name, secure) for name, same, secure in parsed
                      if same == ["none"]]
        if not cross_site:
            return self._result(
                "curl CSRF: no Set-Cookie carries SameSite=None exactly once"
            )
        cookie_name, secure = cross_site[0]
        if not url:
            return self._result(
                "curl CSRF: unprotected state-changing form observed but the "
                "action carries no observation URL — no finding minted",
                dead_letter=[stream[:2000]],
            )
        return self._result(
            "curl CSRF: state-changing form with no anti-CSRF token and a "
            f"SameSite=None cookie ({cookie_name or '<unnamed>'})",
            findings=[self._finding(
                "misconfig.csrf",
                "state-changing form with no anti-CSRF token and a "
                "SameSite=None cookie",
                url=url,
                severity="medium",
                extra={"csrf_form_method": form["method"],
                       "csrf_cookie": cookie_name,
                       "csrf_cookie_secure": secure},
            )],
        )
