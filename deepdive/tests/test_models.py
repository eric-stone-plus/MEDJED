"""Model shape, round-trip and node predicate tests."""

from __future__ import annotations

import unittest

from medjed_deepdive.models import (
    Credential,
    Host,
    ModelError,
    Route,
    Service,
    Session,
    Step,
    Subnet,
    Topology,
    stable_id,
)


class StableIDTest(unittest.TestCase):
    def test_stable_id_is_deterministic_and_prefixed(self) -> None:
        first = stable_id("host", "172.31.0.10")
        second = stable_id("host", "172.31.0.10")
        self.assertEqual(first, second)
        self.assertTrue(first.startswith("host-"))
        self.assertNotEqual(first, stable_id("host", "172.31.0.11"))


class TopologyTest(unittest.TestCase):
    def test_round_trip_preserves_state(self) -> None:
        topology = Topology(
            engagement="range-lab",
            target="172.31.0.0/24",
            subnets=[Subnet(id="net-1", cidr="172.31.0.0/24", proven=True)],
            hosts=[Host(id="host-1", ip="172.31.0.10", live=True)],
            services=[
                Service(id="svc-1", host="172.31.0.10", port=8080, name="http", headed=True)
            ],
            sessions=[
                Session(
                    id="sess-1",
                    host="172.31.0.10",
                    port=8080,
                    user="www-data",
                    uid="33",
                    privilege="user",
                )
            ],
            routes=[
                Route(id="route-1", cidr="172.31.1.0/24", source="session:sess-1", proven=True)
            ],
            steps=[
                Step(
                    phase="map",
                    template="DD-MAP-NMAP-DISCOVER-001",
                    action_id="dd-map-one",
                    instrument="dd-nmap-discover",
                    target={"host": "172.31.0.10"},
                    oracle_ok=True,
                )
            ],
            actions=1,
        )
        restored = Topology.from_dict(topology.to_dict())
        self.assertEqual(restored.to_dict(), topology.to_dict())
        self.assertTrue(restored.nodes()[0].reached)

    def test_unknown_field_is_rejected(self) -> None:
        data = Topology().to_dict()
        data["unexpected"] = True
        with self.assertRaises(ModelError):
            Topology.from_dict(data)

    def test_credential_requires_absolute_path(self) -> None:
        with self.assertRaises(ModelError):
            Credential(
                id="cred-1",
                kind="token",
                target_host="172.31.1.20",
                target_port=4444,
                path="creds/cred-1",
                source_session="sess-1",
            )

    def test_step_rejects_unknown_node(self) -> None:
        with self.assertRaises(ModelError):
            Step(
                phase="map",
                template="DD-MAP-NMAP-DISCOVER-001",
                action_id="dd-map-one",
                instrument="dd-nmap-discover",
                target={"host": "172.31.0.10"},
                oracle_ok=True,
                node="victory",
            )

    def test_host_rejects_invalid_ip(self) -> None:
        with self.assertRaises(ModelError):
            Host(id="host-1", ip="not-an-ip")

    def test_nodes_follow_the_documented_predicates(self) -> None:
        topology = Topology(
            engagement="range-lab",
            target="172.31.0.0/24",
            subnets=[Subnet(id="net-1", cidr="172.31.0.0/24", proven=True)],
            hosts=[
                Host(id="host-1", ip="172.31.0.10"),
                Host(id="host-2", ip="172.31.1.20"),
            ],
            services=[Service(id="svc-1", host="172.31.0.10", port=8080)],
            sessions=[
                Session(
                    id="sess-user",
                    host="172.31.0.10",
                    port=8080,
                    user="www-data",
                    privilege="user",
                ),
                Session(
                    id="sess-root",
                    host="172.31.0.10",
                    port=8080,
                    user="www-data",
                    privilege="root",
                    parent="sess-user",
                ),
                Session(
                    id="sess-child",
                    host="172.31.1.20",
                    port=4444,
                    user="victim",
                    privilege="user",
                    parent="route-1",
                ),
            ],
            routes=[
                Route(id="route-1", cidr="172.31.1.0/24", source="session:sess-root", proven=True)
            ],
        )
        nodes = {node.name: node.reached for node in topology.nodes(report_written=True)}
        self.assertTrue(nodes["map"])
        self.assertTrue(nodes["foothold"])
        self.assertTrue(nodes["privesc"])
        self.assertTrue(nodes["pivot"])
        self.assertTrue(nodes["lateral"])
        self.assertTrue(nodes["report"])


if __name__ == "__main__":
    unittest.main()
