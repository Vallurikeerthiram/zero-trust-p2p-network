"""
Tests for Local Multi-Tab Swarm Mode (LOCAL-TRY branch):
- Filesystem-safe node ident sanitization
- Stale port purging in swarm_registry.json
- Thread-safe P2PNode.stop() immediate port release
- Multi-node local mesh discovery & Zero-Trust file sharing over 127.0.0.1
- Adversarial chunk tampering detection & quarantine across local nodes
"""

import asyncio
import json
import os
import socket
import threading
import time
from unittest.mock import patch

import pytest

from src.core.p2p_node import P2PNode
from src.core.swarm_hub import (
    purge_stale_registry_ports,
    register_node_port,
    safe_read_registry,
    safe_write_registry,
    sanitize_node_ident,
    unregister_node_port,
)


def _find_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_node_thread(node: P2PNode) -> threading.Thread:
    def _runner():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop.run_until_complete(node.start_server())

    t = threading.Thread(target=_runner, daemon=True)
    t.start()
    deadline = time.time() + 5.0
    while time.time() < deadline:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.1)
                if s.connect_ex(("127.0.0.1", node.port)) == 0:
                    return t
        except Exception:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"Node {node.node_name} failed to bind port {node.port}")


class TestLocalSwarmHelpers:
    def test_sanitize_node_ident(self):
        assert sanitize_node_ident("Node 1") == "Node_1"
        assert sanitize_node_ident("  Alice/Bob:Test* ") == "Alice_Bob_Test"
        assert sanitize_node_ident("...") == "Peer"
        assert sanitize_node_ident("") == "Peer"
        assert sanitize_node_ident("Node_2") == "Node_2"

    def test_purge_stale_registry_ports(self, tmp_path):
        reg_file = str(tmp_path / "swarm_registry.json")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            live_port = listener.getsockname()[1]
            dead_port = _find_port()

            with patch("src.core.swarm_hub.REGISTRY_FILE", reg_file):
                safe_write_registry([live_port, dead_port])
                active = purge_stale_registry_ports()
                assert live_port in active
                assert dead_port not in active
                assert safe_read_registry() == [live_port]


class TestLocalMultiNodeMesh:
    def test_three_local_nodes_mesh_share_and_tamper_detection(self, isolated_dir):
        p1, p2, p3 = _find_port(), _find_port(), _find_port()
        reg_path = str(isolated_dir / "swarm_registry.json")

        with open(reg_path, "w") as f:
            json.dump([p1, p2, p3], f)

        os.makedirs("node_data_Node_1", exist_ok=True)
        os.makedirs("node_data_Node_2", exist_ok=True)
        os.makedirs("node_data_Node_3", exist_ok=True)

        n1 = P2PNode(
            host="127.0.0.1",
            port=p1,
            db_path="reputation_Node_1.db",
            storage_dir="node_data_Node_1",
            node_name="Node_1",
            advertise_host="127.0.0.1",
            enable_discovery=False,
        )
        n2 = P2PNode(
            host="127.0.0.1",
            port=p2,
            db_path="reputation_Node_2.db",
            storage_dir="node_data_Node_2",
            node_name="Node_2",
            advertise_host="127.0.0.1",
            enable_discovery=False,
        )
        n3 = P2PNode(
            host="127.0.0.1",
            port=p3,
            db_path="reputation_Node_3.db",
            storage_dir="node_data_Node_3",
            node_name="Node_3",
            advertise_host="127.0.0.1",
            enable_discovery=False,
        )

        try:
            _start_node_thread(n1)
            _start_node_thread(n2)
            _start_node_thread(n3)

            # Wait for auto_sync_loop to pair all 3 local nodes via swarm_registry.json
            deadline = time.time() + 8.0
            while time.time() < deadline:
                if (
                    len(n1.peers) >= 2
                    and len(n2.peers) >= 2
                    and len(n3.peers) >= 2
                ):
                    break
                time.sleep(0.1)

            assert len(n1.peers) >= 2
            assert len(n2.peers) >= 2
            assert len(n3.peers) >= 2

            # Node_1 shares a multi-chunk file
            sample_path = os.path.join("node_data_Node_1", "local_doc.bin")
            sample_bytes = os.urandom(64 * 1024 + 512)  # 2 chunks
            with open(sample_path, "wb") as f:
                f.write(sample_bytes)

            root = n1.broadcast_file_sync(sample_path)
            assert root is not None

            # Node_2 discovers the file via gossip / ping sync
            deadline = time.time() + 6.0
            net_files = {}
            while time.time() < deadline:
                net_files = n2.get_network_files()
                if net_files:
                    break
                time.sleep(0.1)

            assert len(net_files) == 1
            finfo = next(iter(net_files.values()))
            assert finfo["filename"] == "local_doc.bin"
            assert finfo["merkle_root"] == root

            # Node_2 downloads & verifies cleanly
            fut = asyncio.run_coroutine_threadsafe(
                n2.download_file_from_swarm(
                    finfo["filename"],
                    finfo["providers"],
                    finfo["merkle_root"],
                    finfo["total_chunks"],
                    file_id=finfo["merkle_root"],
                ),
                n2.loop,
            )
            assert fut.result(timeout=15.0) is True
            dl_path = os.path.join("node_data_Node_2", "local_doc.bin")
            assert os.path.exists(dl_path)
            with open(dl_path, "rb") as f:
                assert f.read() == sample_bytes

            # Now test adversarial tampering: Node_1 corrupts chunk 0 of a second file
            evil_path = os.path.join("node_data_Node_1", "tampered.bin")
            with open(evil_path, "wb") as f:
                f.write(b"VALID_HEADER_" + b"X" * 1024)
            evil_root = n1.broadcast_file_sync(evil_path)
            n1.set_corrupted_chunks("tampered.bin", [0])

            deadline = time.time() + 6.0
            evil_info = None
            while time.time() < deadline:
                for k, v in n3.get_network_files().items():
                    if v["filename"] == "tampered.bin":
                        evil_info = v
                        break
                if evil_info:
                    break
                time.sleep(0.1)
            assert evil_info is not None

            fut_bad = asyncio.run_coroutine_threadsafe(
                n3.download_file_from_swarm(
                    evil_info["filename"],
                    evil_info["providers"],
                    evil_info["merkle_root"],
                    evil_info["total_chunks"],
                    file_id=evil_info["merkle_root"],
                ),
                n3.loop,
            )
            assert fut_bad.result(timeout=15.0) is False
            assert not os.path.exists(os.path.join("node_data_Node_3", "tampered.bin"))
            assert n3.reputation.is_provider_quarantined(n1.peer_id, "tampered.bin")
            assert n3.reputation.get_trust_score(n1.peer_id) < 50

            # Honest peer Node_2 must also receive the cryptographically verified CORRUPTION_ALERT
            deadline = time.time() + 5.0
            while time.time() < deadline:
                if len(n2.security_alerts) >= 1 and n2.reputation.is_provider_quarantined(n1.peer_id, "tampered.bin"):
                    break
                time.sleep(0.1)
            assert len(n2.security_alerts) >= 1
            assert n2.reputation.is_provider_quarantined(n1.peer_id, "tampered.bin")
            assert n2.reputation.get_trust_score(n1.peer_id) < 50

            # Mirror user flow: Node_2 already pulled local_doc.bin cleanly, then Node_2 tampers it,
            # and Node_3 pulls from [Node_1, Node_2]. Node_3 catches Node_2, fails over to Node_1,
            # and broadcasts alert so Node_1 also quarantines Node_2.
            n2.set_corrupted_chunks("local_doc.bin", [0, 1])
            providers_for_doc = [
                ("127.0.0.1", p2, n2.peer_id, "Node_2"),
                ("127.0.0.1", p1, n1.peer_id, "Node_1"),
            ]
            fut_failover = asyncio.run_coroutine_threadsafe(
                n3.download_file_from_swarm(
                    "local_doc.bin",
                    providers_for_doc,
                    root,
                    finfo["total_chunks"],
                    file_id=root,
                ),
                n3.loop,
            )
            assert fut_failover.result(timeout=15.0) is True
            assert n3.reputation.is_provider_quarantined(n2.peer_id, "local_doc.bin")

            deadline = time.time() + 5.0
            while time.time() < deadline:
                if n1.reputation.is_provider_quarantined(n2.peer_id, "local_doc.bin"):
                    break
                time.sleep(0.1)
            assert len(n1.security_alerts) >= 1
            assert n1.reputation.is_provider_quarantined(n2.peer_id, "local_doc.bin")

            # Cross-thread stop() closes socket promptly
            n1.stop()
            deadline = time.time() + 3.0
            closed = False
            while time.time() < deadline:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(0.1)
                    if s.connect_ex(("127.0.0.1", p1)) != 0:
                        closed = True
                        break
                time.sleep(0.05)
            assert closed is True
        finally:
            n1.stop()
            n2.stop()
            n3.stop()
