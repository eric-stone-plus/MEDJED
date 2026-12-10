"""httpx — alive URLs, their status, title, server and technology stack.

Supports the two shapes the tool is normally driven with:

* ``-json`` / ``-jsonl``: one object per line, or a JSON array;
* the default text form ``URL [status] [title] [webserver] [tech,tech]``.

Assets are the product; httpx does not prove a vulnerability.  The WAF stamp
is a conservative fingerprint from the server/tech/title strings the tool
already printed, not a separate probe.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from . import Parser, json_loads, register

_GROUP = re.compile(r"\[([^\]]*)\]")

_WAF_SIGNS = (
    ("cloudflare", "cloudflare"),
    ("akamai", "akamai"),
    ("imperva", "imperva"),
    ("incapsula", "imperva"),
    ("sucuri", "sucuri"),
    ("big-ip", "f5"),
    ("f5", "f5"),
    ("barracuda", "barracuda"),
    ("netscaler", "citrix"),
    ("awswaf", "aws"),
    ("aws waf", "aws"),
)
_BLOCK_TITLES = (
    "attention required",
    "access denied",
    "request blocked",
    "just a moment",
    "web application firewall",
    "ddos protection",
)


def _valid_url(value: str) -> bool:
    if not value.startswith(("http://", "https://")):
        return False
    try:
        return bool(urlsplit(value).hostname)
    except ValueError:
        return False


def _coerce_tech(value) -> list[str]:
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value
                if item is not None and str(item).strip()]
    return []


def _waf(title: str, webserver: str, tech: list[str]) -> tuple[str, bool]:
    haystack = " ".join([title or "", webserver or "", *tech]).lower()
    vendor = next((name for sign, name in _WAF_SIGNS if sign in haystack), "")
    if not vendor:
        return "", False
    blocked = any(marker in (title or "").lower() for marker in _BLOCK_TITLES)
    return vendor, blocked


@register
class HttpxParser(Parser):
    tool = "httpx"

    def _parse(self, stdout, stderr, action):
        assets: list[dict] = []
        dead: list[str] = []
        text = stdout.strip()

        if text.startswith("["):
            try:
                records = json_loads(text)
            except ValueError:
                records = None
            if isinstance(records, list):
                for item in records:
                    if not isinstance(item, dict):
                        dead.append(str(item)[:500])
                        continue
                    asset = self._asset_from_json(item)
                    if asset is None:
                        dead.append(str(item)[:500])
                        continue
                    assets.append(asset)
                return self._summary(assets, dead, "json")

        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.startswith("{"):
                try:
                    item = json_loads(line)
                except ValueError:
                    dead.append(line[:500])
                    continue
                asset = self._asset_from_json(item) if isinstance(item, dict) else None
                if asset is None:
                    dead.append(line[:500])
                    continue
                assets.append(asset)
                continue
            asset = self._asset_from_text(line, dead)
            if asset is None:
                dead.append(line[:500])
                continue
            assets.append(asset)

        return self._summary(assets, dead, "text")

    def _summary(self, assets, dead, form):
        waf_hits = sum(1 for asset in assets if asset["extra"].get("waf"))
        summary = f"httpx: {len(assets)} alive ({form})"
        if waf_hits:
            summary += f", {waf_hits} behind a WAF"
        if dead:
            summary += f", {len(dead)} unparseable"
        return self._result(summary, assets=assets, dead_letter=dead)

    def _asset_from_json(self, item: dict) -> dict | None:
        value = item.get("url") or item.get("host") or item.get("input")
        if not isinstance(value, str) or not value.strip():
            return None
        value = value.strip()
        tech = _coerce_tech(item.get("tech") or item.get("tech_stack"))
        title = item.get("title")
        webserver = item.get("webserver")
        title = str(title) if title is not None else None
        webserver = str(webserver) if webserver is not None else None
        extra = {
            "status_code": item.get("status_code"),
            "title": title,
            "tech": tech,
            "webserver": webserver,
        }
        vendor, blocked = _waf(title or "", webserver or "", tech)
        if vendor:
            extra["waf"] = vendor
            if blocked:
                extra["waf_blocked"] = True
        if item.get("http2"):
            extra["http2"] = True
        if str(item.get("cdn_type") or "").lower() == "cloud":
            extra["cloud"] = True
        if value.startswith(("http://", "https://")):
            if not _valid_url(value):
                return None
            kind = "url"
        else:
            kind = "host"
        return self._asset(kind, value, extra)

    def _asset_from_text(self, line: str, dead: list[str]) -> dict | None:
        parts = line.split(None, 1)
        if not parts or "://" not in parts[0]:
            return None
        url = parts[0]
        if not _valid_url(url):
            return None
        groups = _GROUP.findall(parts[1] if len(parts) > 1 else "")

        status = None
        if groups and groups[0].isascii() and groups[0].isdigit():
            status = int(groups[0])
            groups = groups[1:]

        title = None
        webserver = None
        tech: list[str] = []
        if len(groups) > 1:
            title = groups[0] or None
            tech = [item.strip() for item in groups[-1].split(",") if item.strip()]
            if len(groups) > 2:
                webserver = groups[1] or None
                if len(groups) > 3:
                    extras = " ".join(group for group in groups[2:-1] if group)
                    if extras:
                        dead.append(f"httpx extra groups ignored: {extras[:400]}")
        elif len(groups) == 1:
            if "," in groups[0]:
                tech = [item.strip() for item in groups[0].split(",") if item.strip()]
            else:
                title = groups[0] or None

        extra = {
            "status_code": status,
            "title": title,
            "tech": tech,
            "webserver": webserver,
        }
        vendor, blocked = _waf(title or "", webserver or "", tech)
        if vendor:
            extra["waf"] = vendor
            if blocked:
                extra["waf_blocked"] = True
        return self._asset("url", url, extra)
