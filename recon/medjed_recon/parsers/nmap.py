"""nmap — XML output into services and a per-host scan stamp.

Driven as ``nmap -sV -oX - <host>``.  Only open ports with a ``<service>``
element become services; closed and filtered ports are the ordinary negative
result and are not dead letters.  One host asset records that nmap ran, so a
per-host rule can close its gate.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from . import Parser, register


@register
class NmapParser(Parser):
    tool = "nmap"

    def _parse(self, stdout, stderr, action):
        services: list[dict] = []
        dead: list[str] = []
        try:
            root = ET.fromstring(stdout or "")
        except ET.ParseError:
            return self._result(
                "nmap: unparseable XML",
                dead_letter=[(stdout or "")[:2000] or "empty nmap output"],
            )

        hosts: list[str] = []
        for host in root.iter("host"):
            addresses = [node.get("addr") or "" for node in host.findall("address")]
            hosts.extend(address for address in addresses if address)
            for port in host.iter("port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                service = port.find("service")
                if service is None:
                    continue
                portid = port.get("portid") or ""
                try:
                    port_number = int(portid)
                except ValueError:
                    dead.append(f"nmap port with invalid portid: {portid[:40]}")
                    continue
                services.append(self._service(
                    port_number,
                    protocol=port.get("protocol") or "tcp",
                    service_name=service.get("name") or "unknown",
                    product=service.get("product") or "",
                    version=service.get("version") or "",
                    banner=service.get("extrainfo") or "",
                ))

        assets: list[dict] = []
        target = str(action.get("host") or "").strip()
        stamps = [target] if target else sorted(set(hosts))
        for host in stamps:
            assets.append(self._asset("host", host, {"nmap_host": host}))

        return self._result(
            f"nmap: {len(services)} open port(s), {len(assets)} host stamp(s)",
            assets=assets,
            services=services,
            dead_letter=dead,
        )
