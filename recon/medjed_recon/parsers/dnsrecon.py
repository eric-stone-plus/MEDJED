"""dnsrecon — DNS records into host assets; a successful AXFR into a finding.

dnsrecon writes records and narration through loguru to stderr, so both
streams are read, stderr first.  Record lines start with a tab and a type:

* std: ``A name address``, ``NS name address``, ``MX exchange address``,
  ``TXT name strings...``, ``SRV name target address port``;
* zone transfer: the same types with slightly different layouts.

Only in-domain names are minted; provider name servers and CNAME targets stay
out of the frontier.  Service labels (``_sip._tcp``) are not hosts.  A
successful transfer becomes one url-less finding per nameserver.
"""

from __future__ import annotations

import re

from . import Parser, register

_LOG = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?[+-]\d{4}\s+"
    r"(TRACE|DEBUG|INFO|SUCCESS|WARNING|ERROR|CRITICAL)\s(.*)$")

_MODELED = frozenset({"A", "AAAA", "SOA", "NS", "MX", "TXT", "SPF", "PTR",
                      "SRV", "CNAME"})
_UNMODELED = frozenset({
    "HINFO", "WKS", "RP", "AFSDB", "LOC", "X25", "ISDN", "RT", "NSAP",
    "NAPTR", "CERT", "SIG", "RRSIG", "DNSKEY", "DS", "NSEC", "NSEC3",
    "NSEC3PARAM", "IPSECKEY",
})
_NAME_TOKEN = re.compile(r"^[A-Za-z0-9_@*.-]+$")
_DEAD_LEN = 120


def _record_name(rtype: str, tokens: list[str], domain: str) -> str:
    if rtype in ("SOA", "NS", "A", "AAAA", "PTR", "CNAME"):
        return tokens[1] if len(tokens) > 1 else ""
    if rtype == "MX":
        if len(tokens) >= 4:
            return tokens[2]
        return tokens[1] if len(tokens) >= 3 else ""
    if rtype == "SRV":
        return tokens[2] if len(tokens) > 2 else ""
    if rtype == "TXT":
        if len(tokens) >= 3 and _NAME_TOKEN.match(tokens[1]):
            candidate = tokens[1].strip(".").lower()
            if candidate == domain or candidate.endswith("." + domain):
                return tokens[1]
        return ""
    return ""


def _normalize(name: str, domain: str) -> str:
    value = name.strip().strip(".").lower()
    if value.startswith("@"):
        value = value[1:].lstrip(".")
    return value or domain


def _in_domain(name: str, domain: str) -> bool:
    return bool(domain) and (name == domain or name.endswith("." + domain))


@register
class DnsreconParser(Parser):
    tool = "dnsrecon"

    def _parse(self, stdout, stderr, action):
        domain = str(action.get("domain") or "").strip().lower().rstrip(".")
        text = (stderr or "")
        if text and not text.endswith("\n"):
            text += "\n"
        text += stdout or ""
        assets: list[dict] = []
        findings: list[dict] = []
        dead: list[str] = []
        minted: set[str] = set()
        unmodeled: set[str] = set()
        transfer_ok: set[str] = set()
        transfer_failed: set[str] = set()
        errors = 0
        current_ns = ""

        def mint(name: str, record_type: str, record: str):
            if name in minted:
                return
            minted.add(name)
            assets.append(self._asset("host", name, {
                "record_type": record_type,
                "record": record,
            }))

        for raw in text.splitlines():
            if not raw.strip():
                continue
            match = _LOG.match(raw)
            if match:
                level, message = match.group(1), match.group(2).rstrip()
            elif raw.startswith("\t"):
                level, message = "INFO", raw.rstrip()
            else:
                dead.append(self._dead(raw.rstrip()))
                continue
            if not message:
                continue
            if level == "ERROR":
                errors += 1

            if message.startswith("\t"):
                tokens = message.strip().split()
                rtype = tokens[0] if tokens else ""
                if rtype in _UNMODELED:
                    unmodeled.add(rtype)
                    continue
                if rtype not in _MODELED:
                    dead.append(self._dead(raw.rstrip()))
                    continue
                name = _record_name(rtype, tokens, domain)
                if not name:
                    continue
                normalized = _normalize(name, domain)
                if _in_domain(normalized, domain) and not normalized.startswith("_"):
                    mint(normalized, rtype, message.strip())
                continue

            if message.startswith("Starting enumeration for domain: "):
                logged = message.split("domain: ", 1)[1].strip().lower().rstrip(".")
                if not domain:
                    domain = logged
                continue
            if message.startswith("Trying NS server "):
                current_ns = message.split("Trying NS server ", 1)[1].strip()
                continue
            if message.endswith(" Has port 53 TCP Open"):
                current_ns = message.split(" Has port 53 TCP Open", 1)[0].strip()
                continue
            if message.startswith("Zone Transfer was successful"):
                if current_ns:
                    transfer_ok.add(current_ns)
                continue
            if message.startswith("Zone Transfer Failed"):
                if current_ns:
                    transfer_failed.add(current_ns)
                continue

        for nameserver in sorted(transfer_ok):
            findings.append(self._finding(
                "info_disclosure.dns_zone_transfer",
                f"DNS zone transfer (AXFR) succeeded for "
                f"{domain or 'the domain'} from {nameserver}",
                url="",
                severity="high",
                extra={"domain": domain, "ns_server": nameserver,
                       "zone_transfer": "success"},
            ))

        bits = [f"dnsrecon: {domain or 'unknown domain'}"]
        if assets:
            bits.append(f"— {len(assets)} host(s)")
        if transfer_ok:
            bits.append("— zone transfer succeeded from "
                        + ", ".join(sorted(transfer_ok)))
        elif transfer_failed:
            bits.append(f"— zone transfer failed on {len(transfer_failed)} server(s)")
        if unmodeled:
            bits.append("— unmodeled record type(s): " + ", ".join(sorted(unmodeled)))
        if errors:
            bits.append(f"— {errors} error-level diagnostic(s)")
        if not assets and not transfer_ok and not transfer_failed:
            bits.append("— no records answered")

        return self._result(" ".join(bits), assets=assets, findings=findings,
                            dead_letter=dead)

    @staticmethod
    def _dead(line: str) -> str:
        return f"unparsed dnsrecon line ({len(line)} chars): {line[:_DEAD_LEN]}"
