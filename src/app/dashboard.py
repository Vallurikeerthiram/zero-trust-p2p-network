import streamlit as st
import threading
import asyncio
import os
import sys
import json
import io
import socket
import uuid
from streamlit_autorefresh import st_autorefresh

# Add project root to sys.path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))
from src.core.p2p_node import P2PNode
from src.discovery.stun_client import get_lan_ip
from src.core.swarm_hub import (
    register_node_port,
    unregister_node_port,
    get_free_port,
    sanitize_node_ident,
)
from src.core.device_registry import (
    get_device_fingerprint,
    parse_device_type,
    get_known_device,
    register_device,
    load_devices,
    save_devices
)

try:
    import qrcode
    HAS_QRCODE = True
except ImportError:
    HAS_QRCODE = False

st.set_page_config(page_title="Zero-Trust P2P (Local Swarm)", layout="wide")

# Determine Hub / Local Multi-Tab mode:
# - If SWARM_HUB_MODE is explicitly set, honor it.
# - Otherwise, if P2P_PORT is NOT explicitly passed (e.g. direct `streamlit run`), default to Local Hub Mode.
_env_hub = os.environ.get("SWARM_HUB_MODE")
if _env_hub is not None:
    IS_HUB_MODE = _env_hub.lower() in ("1", "true", "yes")
else:
    IS_HUB_MODE = "P2P_PORT" not in os.environ

IS_LOCAL_MODE = os.environ.get("LOCAL_HUB_MODE", "1").lower() in ("1", "true", "yes")

# Refresh UI dynamically for active nodes (prevents typing disruption on join screen)
if not (IS_HUB_MODE and "session_node" not in st.session_state):
    st_autorefresh(interval=2500, key="p2p_refresh")

PORT = int(os.environ.get("P2P_PORT", 8000))
NODE_NAME = os.environ.get("P2P_USERNAME") or os.environ.get("NODE_NAME", "")
ident = sanitize_node_ident(NODE_NAME) if NODE_NAME else str(PORT)

DEFAULT_HOST = "127.0.0.1" if IS_LOCAL_MODE else "0.0.0.0"
HOST = os.environ.get("P2P_HOST", DEFAULT_HOST)
ADVERTISE_HOST = os.environ.get("P2P_ADVERTISE_HOST", "127.0.0.1" if IS_LOCAL_MODE else None)
ENABLE_DISCOVERY = os.environ.get(
    "P2P_ENABLE_DISCOVERY",
    os.environ.get("AUTO_DISCOVERY", "0" if IS_LOCAL_MODE else "1")
).lower() in ("1", "true", "yes")
TRACKER_URL = os.environ.get("P2P_TRACKER_URL") or os.environ.get("BOOTSTRAP_TRACKER_URL")
BEACON_PORT = int(os.environ.get("P2P_BEACON_PORT", 50050))
ST_SERVER_PORT = int(os.environ.get("STREAMLIT_PORT", "8500"))

DB_PATH = f"reputation_{ident}.db"
STORAGE_DIR = os.environ.get("STORAGE_DIR", f"node_data_{ident}")


@st.cache_resource
def get_local_nodes_registry():
    """Process-wide registry mapping per-tab tokens to active local P2PNode instances."""
    return {"lock": threading.Lock(), "nodes": {}}


def _next_default_local_name(active_nodes: dict) -> str:
    """Suggest the next unused Node_N name for a new local browser tab."""
    used = {entry.get("name", "").strip().lower() for entry in active_nodes.values()}
    idx = 1
    while f"node_{idx}" in used:
        idx += 1
    return f"Node_{idx}"


@st.cache_resource
def get_p2p_node(host, port, db_path, storage_dir, name, advertise_host=None, enable_discovery=False, tracker_url=None, beacon_port=50050):
    node = P2PNode(
        host=host,
        port=port,
        db_path=db_path,
        storage_dir=storage_dir,
        node_name=name,
        advertise_host=advertise_host,
        enable_discovery=enable_discovery,
        tracker_url=tracker_url,
        beacon_port=beacon_port
    )
    def start_node_in_background():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop.run_until_complete(node.start_server())
    threading.Thread(target=start_node_in_background, daemon=True).start()
    return node


def get_unique_active_peers(node):
    """
    Returns a deduplicated list of active external peers connected to this node.
    - Purges dead / closed peer ports from node.peers
    - Filters out self (node.peer_id)
    - Deduplicates across loopback (127.0.0.1 / ::1) and LAN IP addresses
    - In local multi-tab mode, deduplicates strictly by peer_id so all local tabs remain visible
    """
    loopback_ips = ("127.0.0.1", "localhost", "::1", "0:0:0:0:0:0:0:1", "unknown")
    devices_db = load_devices() if (IS_HUB_MODE and not IS_LOCAL_MODE) else {}
    peer_to_device = {}
    for dev_k, rec in devices_db.items():
        if isinstance(rec, dict) and rec.get("peer_id"):
            peer_to_device[rec["peer_id"]] = rec.get("client_ip") or dev_k

    self_peer_id = getattr(node, "peer_id", "")
    unique_peers = {}

    # Prune closed / disconnected local ports from node.peers
    for p_key in list(node.peers.keys()):
        p_host = p_key[0] if isinstance(p_key, (tuple, list)) else str(p_key)
        p_port = p_key[1] if isinstance(p_key, (tuple, list)) else 0
        if p_port and (p_host in ("127.0.0.1", "localhost", "0.0.0.0", "::1") or p_host == ADVERTISE_HOST):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(0.04)
                    if s.connect_ex(('127.0.0.1', p_port)) != 0:
                        del node.peers[p_key]
                        continue
            except Exception:
                pass

    for p_key, p_val in list(node.peers.items()):
        p_host = p_key[0] if isinstance(p_key, (tuple, list)) else str(p_key)
        p_port = p_key[1] if isinstance(p_key, (tuple, list)) else 0

        if isinstance(p_val, dict):
            p_id = str(p_val.get("peer_id") or p_val.get("id") or "")
            raw_name = str(p_val.get("username") or p_val.get("node_name") or p_val.get("name") or p_val.get("sender_name") or "")
        elif isinstance(p_val, (tuple, list)):
            p_id = str(p_val[0]) if len(p_val) > 0 else ""
            raw_name = str(p_val[1]) if len(p_val) > 1 else ""
        else:
            p_id = str(p_val)
            raw_name = ""

        if not p_id or p_id == self_peer_id:
            continue

        dev_ip = peer_to_device.get(p_id)
        if dev_ip in loopback_ips and p_id == self_peer_id:
            continue

        clean_name = raw_name if (raw_name and raw_name.strip() and raw_name != "Unknown") else f"Node_{p_port}"

        # Deduplication key: in local mode always key by peer_id so multiple tabs on localhost never merge
        if not IS_LOCAL_MODE and dev_ip and dev_ip not in loopback_ips:
            dedup_key = f"dev_{dev_ip}"
        else:
            dedup_key = f"pid_{p_id}"

        if dedup_key not in unique_peers:
            unique_peers[dedup_key] = {
                "host": p_host,
                "port": p_port,
                "peer_id": p_id,
                "username": clean_name
            }
        else:
            existing = unique_peers[dedup_key]
            if existing["host"] in ("127.0.0.1", "localhost") and p_host not in ("127.0.0.1", "localhost"):
                existing["host"] = p_host
            if existing["username"].startswith("Node_") and not clean_name.startswith("Node_"):
                existing["username"] = clean_name
            if p_port:
                existing["port"] = p_port

    return list(unique_peers.values())


if IS_HUB_MODE:
    local_registry = get_local_nodes_registry()

    # Handle user who explicitly left the network in this tab
    if st.session_state.get("has_exited_network", False):
        st.title("🛡️ Zero-Trust P2P — Local Multi-Tab Swarm")
        st.info("👋 This tab's node has been stopped and removed from the local swarm.")
        if st.button("🚀 Start a New Node in This Tab", type="primary"):
            st.session_state.pop("has_exited_network", None)
            st.session_state.pop("pending_tab_token", None)
            st.query_params.clear()
            st.rerun()
        st.stop()

    if IS_LOCAL_MODE:
        url_token = str(st.query_params.get("dev", "") or "").strip()
        autostart_name = str(st.query_params.get("autostart", "") or "").strip()

        def _launch_local_tab_node(tab_tok: str, requested_name: str):
            """Atomically allocate port, start P2PNode, and register this tab in local_registry."""
            clean_name = (requested_name or "").strip()
            safe_ident = sanitize_node_ident(clean_name)
            with local_registry["lock"]:
                for existing_tok, entry in local_registry["nodes"].items():
                    if (
                        entry.get("name", "").strip().lower() == clean_name.lower()
                        or entry.get("ident", "").lower() == safe_ident.lower()
                    ):
                        return False, existing_tok, entry

                session_port = get_free_port(8020, 8950)
                register_node_port(session_port)
                s_storage = f"node_data_{safe_ident}"
                os.makedirs(s_storage, exist_ok=True)
                s_db = f"reputation_{safe_ident}.db"

                s_node = P2PNode(
                    host="127.0.0.1",
                    port=session_port,
                    db_path=s_db,
                    storage_dir=s_storage,
                    node_name=clean_name,
                    advertise_host="127.0.0.1",
                    enable_discovery=False,
                    tracker_url=None,
                    beacon_port=BEACON_PORT
                )
                def run_s_node_local():
                    loop = asyncio.new_event_loop()
                    asyncio.set_event_loop(loop)
                    loop.run_until_complete(s_node.start_server())
                threading.Thread(target=run_s_node_local, daemon=True).start()

                entry = {
                    "node": s_node,
                    "port": session_port,
                    "name": clean_name,
                    "ident": safe_ident,
                    "storage": s_storage,
                    "db": s_db,
                }
                local_registry["nodes"][tab_tok] = entry
                return True, tab_tok, entry

        # Reattach existing tab session after browser refresh (F5) if token is still active
        if "session_node" not in st.session_state and url_token:
            with local_registry["lock"]:
                existing_entry = local_registry["nodes"].get(url_token)
            if existing_entry is not None:
                st.session_state["session_node"] = existing_entry["node"]
                st.session_state["session_port"] = existing_entry["port"]
                st.session_state["session_name"] = existing_entry["name"]
                st.session_state["session_storage"] = existing_entry["storage"]
                st.session_state["device_key"] = url_token
                st.rerun()

        # Auto-launch node immediately when opened with ?autostart=Node_X
        if "session_node" not in st.session_state and autostart_name:
            if "pending_tab_token" not in st.session_state:
                st.session_state["pending_tab_token"] = f"local_{uuid.uuid4().hex[:10]}"
            tab_token = st.session_state["pending_tab_token"]
            created, resolved_tok, entry = _launch_local_tab_node(tab_token, autostart_name)
            st.query_params.clear()
            st.query_params["dev"] = resolved_tok
            st.session_state["session_node"] = entry["node"]
            st.session_state["session_port"] = entry["port"]
            st.session_state["session_name"] = entry["name"]
            st.session_state["session_storage"] = entry["storage"]
            st.session_state["device_key"] = resolved_tok
            st.session_state.pop("pending_tab_token", None)
            st.rerun()

        if "session_node" not in st.session_state:
            st.title("🛡️ Zero-Trust P2P — Local Multi-Tab Swarm")
            st.markdown("##### Run independent P2P nodes locally — each browser tab acts as its own Zero-Trust peer.")

            with local_registry["lock"]:
                active_snapshot = dict(local_registry["nodes"])

            if "pending_tab_token" not in st.session_state:
                st.session_state["pending_tab_token"] = f"local_{uuid.uuid4().hex[:10]}"
            tab_token = st.session_state["pending_tab_token"]

            col_j1, col_j2 = st.columns([3, 2])
            with col_j1:
                suggested_name = _next_default_local_name(active_snapshot)
                with st.form("hub_join_form"):
                    user_input = st.text_input(
                        "Enter Node Name / Handle for this Tab:",
                        value=suggested_name,
                        placeholder="e.g. Node_1, Node_2, Alice, Bob"
                    )
                    join_submitted = st.form_submit_button(
                        "🚀 Launch Node in This Tab",
                        type="primary",
                        use_container_width=True
                    )
                    if join_submitted:
                        clean_name = (user_input or "").strip() or suggested_name
                        created, resolved_tok, entry = _launch_local_tab_node(tab_token, clean_name)

                        if not created:
                            st.error(f"⚠️ Node `{clean_name}` is already running in another tab. Choose a unique name (e.g. `{suggested_name}`).")
                        else:
                            st.query_params["dev"] = resolved_tok
                            st.session_state["session_node"] = entry["node"]
                            st.session_state["session_port"] = entry["port"]
                            st.session_state["session_name"] = entry["name"]
                            st.session_state["session_storage"] = entry["storage"]
                            st.session_state["device_key"] = resolved_tok
                            st.session_state.pop("pending_tab_token", None)
                            st.rerun()

            with col_j2:
                st.subheader(f"🖥️ Active Local Nodes ({len(active_snapshot)})")
                if not active_snapshot:
                    st.info("No nodes running yet. Start **Node_1** here, then open another tab at the same URL for **Node_2**!")
                else:
                    for tok, entry in active_snapshot.items():
                        n_name = entry["name"]
                        n_port = entry["port"]
                        st.markdown(f"- 🟢 **{n_name}** (`127.0.0.1:{n_port}`) — [Open Tab](/?dev={tok})")
                    st.caption("💡 Each tab runs an isolated RSA identity, local storage folder, and SQLite reputation DB.")

            st.stop()
        else:
            node = st.session_state["session_node"]
            PORT = st.session_state["session_port"]
            NODE_NAME = st.session_state["session_name"]
            STORAGE_DIR = st.session_state["session_storage"]
    else:
        # Remote Wi-Fi Hub Mode (non-local)
        client_ip = getattr(st.context, "ip_address", None)
        if not client_ip and hasattr(st, "context") and hasattr(st.context, "headers"):
            client_ip = (
                st.context.headers.get("x-forwarded-for", "").split(",")[0].strip()
                or st.context.headers.get("remote-addr")
            )
        if not client_ip:
            client_ip = "127.0.0.1"

        user_agent = ""
        if hasattr(st, "context") and hasattr(st.context, "headers"):
            user_agent = st.context.headers.get("user-agent", "")

        if client_ip and client_ip not in ("127.0.0.1", "localhost", "::1", "unknown"):
            device_key = f"ip_{client_ip.replace('.', '_')}"
        else:
            dev_token = st.query_params.get("dev", "")
            device_key = get_device_fingerprint(client_ip, user_agent, token=dev_token)

        known_record = get_known_device(device_key)
        if not known_record and client_ip and client_ip not in ("127.0.0.1", "localhost", "::1", "unknown"):
            all_devs = load_devices()
            for k, rec in all_devs.items():
                if isinstance(rec, dict) and rec.get("client_ip") == client_ip:
                    known_record = rec
                    break

        detected_dev_type = parse_device_type(user_agent)

        if "session_node" not in st.session_state and known_record and not st.session_state.get("has_exited_network", False):
            clean_name = known_record["username"]
            session_port = get_free_port(8020, 8950)
            register_node_port(session_port)
            s_storage = f"node_data_{clean_name}"
            os.makedirs(s_storage, exist_ok=True)
            s_db = f"reputation_{clean_name}.db"

            s_node = P2PNode(
                host=HOST,
                port=session_port,
                db_path=s_db,
                storage_dir=s_storage,
                node_name=clean_name,
                advertise_host=ADVERTISE_HOST,
                enable_discovery=ENABLE_DISCOVERY,
                tracker_url=TRACKER_URL,
                beacon_port=BEACON_PORT
            )
            def run_s_node_known():
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                loop.run_until_complete(s_node.start_server())
            threading.Thread(target=run_s_node_known, daemon=True).start()

            st.session_state["session_node"] = s_node
            st.session_state["session_port"] = session_port
            st.session_state["session_name"] = clean_name
            st.session_state["session_storage"] = s_storage
            st.session_state["device_key"] = device_key
            st.query_params["dev"] = device_key
            st.rerun()

        if "session_node" not in st.session_state:
            st.title("🛡️ Zero-Trust P2P Swarm Hub")
            st.markdown("##### Instant Encrypted File Sharing across Phones & Laptops")

            if known_record:
                st.success(f"📱 Recognized Device: **{known_record['device_type']}** (`{client_ip}`) — Last used by **{known_record['username']}**")
            else:
                st.info(f"✨ **New Device Detected:** {detected_dev_type} (`{client_ip}`). Enter your name to join:")

            lan_ip = get_lan_ip()
            invite_url = f"http://{lan_ip}:{ST_SERVER_PORT}"

            col_j1, col_j2 = st.columns([3, 2])
            with col_j1:
                with st.form("hub_join_form"):
                    default_name = known_record["username"] if known_record else (NODE_NAME if NODE_NAME else "")
                    user_input = st.text_input("Enter your Name / Handle:", value=default_name, placeholder="e.g. Host, Keerthi, Rahul")
                    join_submitted = st.form_submit_button("🚀 Enter Network Now", type="primary", use_container_width=True)
                    if join_submitted:
                        clean_name = user_input.strip() if user_input else f"Peer_{os.urandom(2).hex()}"
                        session_port = get_free_port(8020, 8950)
                        register_node_port(session_port)
                        s_storage = f"node_data_{clean_name}"
                        os.makedirs(s_storage, exist_ok=True)
                        s_db = f"reputation_{clean_name}.db"

                        s_node = P2PNode(
                            host=HOST,
                            port=session_port,
                            db_path=s_db,
                            storage_dir=s_storage,
                            node_name=clean_name,
                            advertise_host=ADVERTISE_HOST,
                            enable_discovery=ENABLE_DISCOVERY,
                            tracker_url=TRACKER_URL,
                            beacon_port=BEACON_PORT
                        )
                        def run_s_node():
                            loop = asyncio.new_event_loop()
                            asyncio.set_event_loop(loop)
                            loop.run_until_complete(s_node.start_server())
                        threading.Thread(target=run_s_node, daemon=True).start()

                        register_device(device_key, clean_name, client_ip=client_ip, user_agent=user_agent, peer_port=session_port, peer_id=s_node.peer_id)
                        st.query_params["dev"] = device_key

                        st.session_state["session_node"] = s_node
                        st.session_state["session_port"] = session_port
                        st.session_state["session_name"] = clean_name
                        st.session_state["session_storage"] = s_storage
                        st.session_state["device_key"] = device_key
                        st.session_state.pop("switch_user", None)
                        st.rerun()

            with col_j2:
                if HAS_QRCODE:
                    st.caption("📲 **Scan with Phone to Join:**")
                    qr_img = qrcode.make(invite_url)
                    buf = io.BytesIO()
                    qr_img.save(buf, format="PNG")
                    st.image(buf.getvalue(), width=220)
                    st.markdown(f"**Direct Link:** `{invite_url}`")

            st.stop()
        else:
            node = st.session_state["session_node"]
            PORT = st.session_state["session_port"]
            NODE_NAME = st.session_state["session_name"]
            STORAGE_DIR = st.session_state["session_storage"]
else:
    node = get_p2p_node(
        HOST, PORT, DB_PATH, STORAGE_DIR, NODE_NAME,
        advertise_host=ADVERTISE_HOST,
        enable_discovery=ENABLE_DISCOVERY,
        tracker_url=TRACKER_URL,
        beacon_port=BEACON_PORT
    )

# Ensure local available_files strictly matches what is on disk locally
if os.path.exists(STORAGE_DIR):
    local_disk_files = set(os.listdir(STORAGE_DIR))
    for fname in list(node.available_files.keys()):
        if fname not in local_disk_files:
            del node.available_files[fname]

# Keep node aware of latest local files on refresh cycles
node.scan_local_directory()

title_suffix = f" (Name: {NODE_NAME})" if NODE_NAME else f" (Port: {PORT})"
st.title(f"Zero-Trust P2P Swarm Node{title_suffix}")
st.markdown(f"**My Peer ID:** `{node.peer_id}`")

# Security Alerts Banner
if node.security_alerts:
    with st.expander(f"🚨 Swarm Security Broadcasts ({len(node.security_alerts)} incident(s) reported)", expanded=True):
        for alert in reversed(node.security_alerts[-5:]):
            st.warning(
                f"🕒 `[{alert['timestamp']}]` **Reporter:** {alert['reporter']} broadcasted that "
                f"**{alert['bad_peer']}** (`{alert['bad_peer_id'][:8]}...`) served corrupted chunk "
                f"**#{alert['chunk_index']}** for `📄 {alert['filename']}`. *(Provider quarantined for this file)*"
            )

# Sidebar Identity Display (F27)
with st.sidebar:
    st.header("👤 My Identity")
    username_display = node.node_name if node.node_name else f"Node_{node.port}"
    st.markdown(f"**Username:** {username_display}")
    st.markdown(f"**Local Address:** `{node.host}:{node.port}`")
    adv_host = getattr(node, 'advertised_host', node.host)
    st.markdown(f"**Advertised Address:** `{adv_host}:{node.port}`")
    st.markdown(f"**Peer ID:** `{node.peer_id[:8]}...`")
    st.caption(f"Full Peer ID: `{node.peer_id}`")

    if IS_HUB_MODE and "session_node" in st.session_state:
        if IS_LOCAL_MODE:
            st.divider()
            st.link_button(
                "➕ Open New Node Tab",
                f"http://localhost:{ST_SERVER_PORT}",
                type="primary",
                use_container_width=True
            )
            local_reg = get_local_nodes_registry()
            with local_reg["lock"]:
                reg_items = list(local_reg["nodes"].items())
            if reg_items:
                st.caption(f"**Active Local Tabs ({len(reg_items)}):**")
                cur_tok = st.session_state.get("device_key")
                for tok, entry in reg_items:
                    tag = " *(this tab)*" if tok == cur_tok else f" — [Open](/?dev={tok})"
                    st.markdown(f"- 🟢 **{entry['name']}** `:{entry['port']}`{tag}")
            st.divider()

        if st.button("🔴 Exit Network / Leave", use_container_width=True, type="secondary"):
            node.stop()
            unregister_node_port(PORT)
            dev_k = st.session_state.get("device_key")
            if IS_LOCAL_MODE:
                local_reg = get_local_nodes_registry()
                with local_reg["lock"]:
                    if dev_k in local_reg["nodes"]:
                        del local_reg["nodes"][dev_k]
            elif dev_k:
                devs = load_devices()
                if dev_k in devs:
                    del devs[dev_k]
                    save_devices(devs)
                for dk, dv in list(devs.items()):
                    if isinstance(dv, dict) and dv.get("peer_id") == getattr(node, "peer_id", None):
                        del devs[dk]
                        save_devices(devs)
            st.query_params.clear()
            st.session_state["has_exited_network"] = True
            st.session_state.pop("session_node", None)
            st.toast("👋 You have left the network.")
            st.rerun()

    if HAS_QRCODE and not IS_LOCAL_MODE:
        with st.expander("📲 Invite Phone / Laptop", expanded=False):
            lan_ip = get_lan_ip()
            invite_url = f"http://{lan_ip}:{ST_SERVER_PORT}"
            st.markdown(f"**Share link on same Wi-Fi:**\n`{invite_url}`")
            qr_img = qrcode.make(invite_url)
            buf = io.BytesIO()
            qr_img.save(buf, format="PNG")
            st.image(buf.getvalue(), caption="Scan to join from phone or laptop", use_container_width=True)

st.divider()


tab_host, tab_peer = st.tabs(["👑 Swarm Server & Host Command Center", "📁 Peer Node & File Transfers"])

with tab_host:
    # 1. Host KPI Metrics Bar
    m_col1, m_col2, m_col3, m_col4 = st.columns(4)
    active_peers_list = get_unique_active_peers(node)
    active_peers_count = len(active_peers_list)
    total_files_count = len(node.get_network_files()) + len(node.available_files)
    alerts_count = len(node.security_alerts)
    lan_ip = get_lan_ip()

    with m_col1:
        st.metric("🟢 Active Swarm Peers", f"{active_peers_count} online", delta=f"{active_peers_count} connected")
    with m_col2:
        st.metric("📦 Swarm File Catalog", f"{total_files_count} files", delta="Shared in mesh")
    with m_col3:
        if alerts_count == 0:
            st.metric("🛡️ Swarm Security", "100% Healthy", delta="Zero Incidents")
        else:
            st.metric("🚨 Byzantine Incidents", f"{alerts_count} Alerts", delta="Quarantine Active", delta_color="inverse")
    with m_col4:
        if IS_LOCAL_MODE:
            st.metric("🖥️ Local Swarm Gateway", f"localhost:{ST_SERVER_PORT}")
        else:
            st.metric("🌐 Host Wi-Fi Gateway", f"{lan_ip}:{ST_SERVER_PORT}")

    st.markdown("---")

    host_left, host_right = st.columns([5, 3])

    with host_left:
        st.subheader("🖥️ Live Connected Devices & Peer Roster")
        if IS_LOCAL_MODE:
            st.caption("All local node tabs currently connected to this Zero-Trust swarm:")
        else:
            st.caption("All phones, tablets, and computers currently active in your zero-trust swarm:")

        if not active_peers_list:
            if IS_LOCAL_MODE:
                st.info(f"👋 No other local nodes connected yet. Click **➕ Launch Another Node Tab** on the right (or open `http://localhost:{ST_SERVER_PORT}` in a new browser tab) to start Node 2!")
            else:
                st.info("👋 No external devices connected yet. Friends on your Wi-Fi can scan the QR code on the right to join!")
        else:
            for p_info in active_peers_list:
                p_host = p_info["host"]
                p_port = p_info["port"]
                p_id = p_info["peer_id"]
                p_name = p_info["username"]

                trust = node.reputation.get_trust_score(p_id)
                is_bl = node.reputation.is_blacklisted(p_id)
                quar = node.reputation.get_quarantined_files_for_peer(p_id)

                status_label = "🚨 BLACKLISTED" if is_bl else ("⚠️ CAUTION" if trust < 50 else "✅ TRUSTED")
                status_color = "red" if is_bl else ("orange" if trust < 50 else "green")

                with st.container(border=True):
                    dev_col1, dev_col2 = st.columns([3, 1])
                    with dev_col1:
                        st.markdown(f"**👤 {p_name}** &nbsp; `:{p_port}` &nbsp; <span style='color:{status_color};font-weight:bold;'>[{status_label}]</span>", unsafe_allow_html=True)
                        st.caption(f"Endpoint: `{p_host}:{p_port}` | Device ID: `{p_id[:12]}...`")
                        st.progress(max(0, min(100, trust)) / 100.0, text=f"Cryptographic Trust Score: {trust}/100")
                        if quar:
                            st.error(f"Quarantined for: {', '.join(quar)}")
                    with dev_col2:
                        p_files = node.peer_files.get(p_id, {})
                        st.metric("Files", f"{len(p_files)}")
                        if is_bl or quar or trust < 50:
                            if st.button(f"Reset {p_name}", key=f"srv_rst_{p_id[:8]}"):
                                node.reputation.unblacklist_peer(p_id)
                                node.reputation.unquarantine_provider(p_id)
                                st.toast(f"Reset {p_name} status!")
                                st.rerun()

        st.subheader("📜 Swarm Security & Cryptographic Audit Stream")
        if not node.security_alerts:
            st.success("🛡️ **Clean Ledger:** All chunks verified against RFC 6962 domain-separated Merkle trees with zero corruption events.")
        else:
            for s_alert in reversed(node.security_alerts[-10:]):
                st.warning(
                    f"🕒 `[{s_alert['timestamp']}]` Provider **{s_alert['bad_peer']}** served corrupt chunk "
                    f"#{s_alert['chunk_index']} for `{s_alert['filename']}`. Proof verified; peer quarantined."
                )

    with host_right:
        if IS_LOCAL_MODE:
            st.subheader("🖥️ Local Multi-Tab Launcher")
            st.caption("Open another browser tab to spin up an independent local peer:")
            local_hub_url = f"http://localhost:{ST_SERVER_PORT}"
            st.markdown(f"**New Node URL:** `{local_hub_url}`")
            st.link_button("➕ Launch Another Node Tab", local_hub_url, type="primary", use_container_width=True)

            local_reg = get_local_nodes_registry()
            with local_reg["lock"]:
                all_local = list(local_reg["nodes"].items())
            if all_local:
                st.markdown("**Running Node Tabs:**")
                cur_tok = st.session_state.get("device_key")
                for tok, entry in all_local:
                    with st.container(border=True):
                        badge = "🟢 *(This Tab)*" if tok == cur_tok else f"🔗 [Switch to Tab](/?dev={tok})"
                        st.markdown(f"**{entry['name']}** &nbsp; `127.0.0.1:{entry['port']}` &nbsp; {badge}")
                        st.caption(f"Storage: `{entry['storage']}/`")

            st.info("💡 **Local Swarm Mesh:** Every tab auto-discovers and connects to all other local tabs over `127.0.0.1` via `swarm_registry.json` with zero Wi-Fi/IP setup.")

            with st.expander("🌐 Local Node Interfaces", expanded=True):
                st.markdown(f"**Local Interface:** `{node.host}:{node.port}`")
                adv = getattr(node, "advertised_host", node.host)
                st.markdown(f"**Advertised Host:** `{adv}:{node.port}`")
                st.markdown(f"**Mesh Sync:** Loopback `127.0.0.1` ✅ Active")
        else:
            st.subheader("📲 Invite Phones & Laptops")
            st.caption("Point any phone camera or laptop browser to this address:")
            hub_url = f"http://{lan_ip}:{ST_SERVER_PORT}"
            st.markdown(f"**Direct Link:** `{hub_url}`")

            if HAS_QRCODE:
                qr_img = qrcode.make(hub_url)
                buf = io.BytesIO()
                qr_img.save(buf, format="PNG")
                st.image(buf.getvalue(), caption="Scan with iPhone / Android Camera to Join", use_container_width=True)

            st.info("💡 **Zero-Install Protocol:** Guests do not need Python or Git. They open the link, pick a username, and their device becomes an active peer instantly.")

            with st.expander("🌐 Host Network Interfaces", expanded=True):
                st.markdown(f"**Local Interface:** `{node.host}:{node.port}`")
                adv = getattr(node, "advertised_host", node.host)
                st.markdown(f"**Advertised Host:** `{adv}:{node.port}`")
                st.markdown(f"**Wi-Fi LAN IP:** `{lan_ip}`")
                wan_ip = getattr(node, "wan_ip", None)
                if wan_ip:
                    st.markdown(f"**Public WAN (STUN):** `{wan_ip}`")
                st.markdown(f"**Discovery Beacons:** UDP `50050` {'✅ Active' if getattr(node, 'enable_discovery', False) else '⚪ Off'}")

with tab_peer:
    col1, col2, col3 = st.columns(3)

    with col1:
        st.header("🌐 1. Network")

        # Display flash status notification from manual connect action
        if "manual_connect_result" in st.session_state:
            status_type, msg = st.session_state.pop("manual_connect_result")
            if status_type == "success":
                st.success(msg)
            elif status_type == "warning":
                st.warning(msg)
            else:
                st.error(msg)

        # Manual Connect UI Form (F31)
        with st.expander("🔗 Connect to Peer (Manual)", expanded=not IS_LOCAL_MODE):
            with st.form("manual_connect_form", clear_on_submit=False):
                c_ip, c_port = st.columns([3, 2])
                with c_ip:
                    target_ip = st.text_input(
                        "Peer IP / Host",
                        value="127.0.0.1",
                        help="Enter peer LAN or WAN IP address"
                    )
                with c_port:
                    target_port = st.number_input(
                        "Peer Port",
                        min_value=1,
                        max_value=65535,
                        value=8020 if IS_LOCAL_MODE else 5001,
                        step=1,
                        help="Target peer listening port"
                    )
                connect_btn = st.form_submit_button("Connect to Peer", use_container_width=True)

                if connect_btn:
                    clean_ip = target_ip.strip() if target_ip else ""
                    clean_port = int(target_port)

                    if not clean_ip:
                        st.warning("⚠️ Peer IP / Host cannot be empty.")
                    else:
                        loop = getattr(node, 'loop', None)
                        success = False
                        message = ""
                        with st.spinner(f"Connecting to peer at {clean_ip}:{clean_port}..."):
                            try:
                                if loop is not None and loop.is_running():
                                    future = asyncio.run_coroutine_threadsafe(
                                        node.connect_to_peer(clean_ip, clean_port),
                                        loop
                                    )
                                    success, message = future.result(timeout=10.0)
                                else:
                                    success, message = node.connect_to_peer_sync(
                                        clean_ip, clean_port, timeout=10.0
                                    )
                            except Exception as err:
                                success = False
                                message = f"Connection error: {err}"

                        if success:
                            st.session_state["manual_connect_result"] = ("success", f"✅ {message}")
                            st.toast(f"✅ {message}")
                            st.rerun()
                        else:
                            st.error(f"❌ {message}")

        st.write("Peers discovered in the swarm:")
    
        active_peers = get_unique_active_peers(node)

        if not active_peers:
            st.info("Searching for peers... (They will appear here automatically)")
        else:
            for p_info in active_peers:
                peer_host = p_info["host"]
                peer_port = p_info["port"]
                peer_id = p_info["peer_id"]
                peer_name = p_info["username"]
                
                trust_score = node.reputation.get_trust_score(peer_id)
                is_blacklisted = node.reputation.is_blacklisted(peer_id)
                quarantined_files = node.reputation.get_quarantined_files_for_peer(peer_id)
            
                if is_blacklisted:
                    status = "🚨 BLACKLISTED"
                elif trust_score < 50:
                    status = "⚠️ CAUTION (LOW TRUST)"
                else:
                    status = "✅ TRUSTED"
            
                with st.container(border=True):
                    st.markdown(f"**Peer:** {peer_name} (`{peer_id[:8]}...`)")
                    st.markdown(f"**Endpoint:** `{peer_host}:{peer_port}`")
                    st.markdown(f"**Trust Score:** {trust_score} | {status}")
                
                    if quarantined_files:
                        st.error(f"🚫 Quarantined for: {', '.join(quarantined_files)}")
                
                    if is_blacklisted or quarantined_files or trust_score < 50:
                        if st.button(f"🔓 Reset / Unblacklist {peer_name}", key=f"unbl_{peer_id[:8]}"):
                            node.reputation.unblacklist_peer(peer_id)
                            node.reputation.unquarantine_provider(peer_id)
                            st.toast(f"Reset status for {peer_name}!")
                            st.rerun()
                
                    peer_files = node.peer_files.get(peer_id, {})
                    if peer_files:
                        st.write("**Files Shared:**")
                        for pf in peer_files:
                            is_pf_quar = node.reputation.is_provider_quarantined(peer_id, pf)
                            if is_pf_quar:
                                st.markdown(f"- 📄 ~~{pf}~~ *(🚫 Quarantined)*")
                            else:
                                st.write(f"- 📄 {pf}")
                    else:
                        st.write("*No files shared*")

    with col2:
        st.header("📂 2. My Local Files")
        st.write("Files in your local storage directory:")
    
        local_files = []
        if os.path.exists(STORAGE_DIR):
            local_files = [f for f in os.listdir(STORAGE_DIR) if os.path.isfile(os.path.join(STORAGE_DIR, f))]
        
        if local_files:
            for f in local_files:
                file_path = os.path.join(STORAGE_DIR, f)
                file_size_bytes = os.path.getsize(file_path) if os.path.exists(file_path) else 0
                file_size_kb = file_size_bytes / 1024
            
                total_chunks = node.available_files.get(f, {}).get(
                    'total_chunks', 
                    max(1, (file_size_bytes + 64 * 1024 - 1) // (64 * 1024))
                )
            
                with st.container(border=True):
                    col_finfo, col_fdel = st.columns([3, 1])
                    with col_finfo:
                        st.markdown(f"📄 **{f}**")
                        st.caption(f"Size: {file_size_kb:.1f} KB | Chunks: {total_chunks}")
                    with col_fdel:
                        if st.button("🗑️ Delete", key=f"del_{f}"):
                            node.delete_local_file(f)
                            st.toast(f"Deleted {f} from local storage!")
                            st.rerun()
                        try:
                            with open(file_path, "rb") as fp_in:
                                st.download_button(
                                    label="📥 Save",
                                    data=fp_in.read(),
                                    file_name=f,
                                    key=f"save_device_{f}",
                                    use_container_width=True
                                )
                        except Exception:
                            pass

                    # Adversarial Chunk Tampering Control
                    corrupted_chunks = node.get_corrupted_chunks(f)
                    is_tampering = len(corrupted_chunks) > 0
                
                    status_badge = f"🚨 TAMPERING (Chunks: {sorted(list(corrupted_chunks))})" if is_tampering else "Normal"
                    with st.expander(f"😈 Adversarial Mode [{status_badge}]"):
                        st.markdown("*Simulate an attacker by serving corrupted/poisoned chunks to peers:*")
                    
                        selected_chunks = st.multiselect(
                            f"Select chunks of '{f}' to corrupt (1 or more):",
                            options=list(range(total_chunks)),
                            default=[c for c in corrupted_chunks if c < total_chunks],
                            key=f"corrupt_sel_{f}",
                            format_func=lambda idx: f"Chunk #{idx}"
                        )
                    
                        if set(selected_chunks) != corrupted_chunks:
                            node.set_corrupted_chunks(f, selected_chunks)
                            st.rerun()
                        
                        if selected_chunks:
                            st.error(f"🚨 ACTIVE: When peers request chunk(s) {selected_chunks}, corrupted data will be sent to test Zero-Trust detection!")
                        else:
                            st.success("✅ Clean: Chunks are served honestly.")
        else:
            st.info("No files in local directory. Place files here to share them.")
        
        st.write("---")
        uploaded_file = st.file_uploader("Upload to local storage")
        if uploaded_file is not None:
            upload_key = f"uploaded_{uploaded_file.name}_{uploaded_file.size}"
            if st.session_state.get("last_uploaded") != upload_key:
                st.session_state["last_uploaded"] = upload_key
                if not os.path.exists(STORAGE_DIR):
                    os.makedirs(STORAGE_DIR)
                try:
                    clean_filename = node.file_manager.validate_filename(uploaded_file.name)
                    file_path = os.path.join(STORAGE_DIR, clean_filename)
                    with open(file_path, "wb") as f:
                        f.write(uploaded_file.getbuffer())
                    # Gossip new file across swarm immediately (F19)
                    node.broadcast_file_sync(file_path)
                    st.success(f"Saved {clean_filename}! Gossiped to swarm.")
                    node.scan_local_directory()
                    st.rerun()
                except ValueError as e:
                    st.error(f"Invalid upload filename: {e}")

    with col3:
        st.header("⬇️ 3. Network Files")
        st.write("Files available to pull from the swarm:")

        # Display status notifications from previous actions
        for s_key in list(st.session_state.keys()):
            if s_key.startswith("download_status_"):
                status_type, msg = st.session_state.pop(s_key)
                if status_type == "success":
                    st.success(msg)
                else:
                    st.error(msg)
    
        # Use Merkle-root bound file grouping to prevent collision spoofing (F14)
        network_files_map = node.get_network_files()
        local_files_set = set(os.listdir(STORAGE_DIR)) if os.path.exists(STORAGE_DIR) else set()
        local_roots_set = {
            finfo.get('merkle_root') for finfo in node.available_files.values() if finfo.get('merkle_root')
        }
    
        # Filter out files already present locally with the same cryptographic Merkle root
        pullable_files = {
            k: v for k, v in network_files_map.items() if v['merkle_root'] not in local_roots_set
        }
    
        if not pullable_files:
            st.info("No new files available to pull.")
        else:
            for swarm_key, finfo in pullable_files.items():
                fname = finfo['filename']
                expected_root = finfo['merkle_root']
                total_chunks = finfo['total_chunks']
                providers = finfo['providers']
            
                with st.container(border=True):
                    st.write(f"📄 **{fname}**")
                    st.caption(f"Merkle Root: `{expected_root[:16]}...` | Total Chunks: {total_chunks}")
                
                    # Deduplicate providers by peer_id so each distinct peer is listed once
                    unique_prov_dict = {}
                    for p in providers:
                        p_host = p[0]
                        p_port = p[1]
                        p_id = p[2]
                        p_name = p[3] if len(p) > 3 else f"Node_{p_port}"
                        prov_key = p_id if p_id else f"{p_host}:{p_port}"
                        if prov_key not in unique_prov_dict:
                            unique_prov_dict[prov_key] = (p_host, p_port, p_id, p_name)
                        elif unique_prov_dict[prov_key][0] in ("127.0.0.1", "localhost") and p_host not in ("127.0.0.1", "localhost"):
                            unique_prov_dict[prov_key] = (p_host, p_port, p_id, p_name)
                    deduped_providers = list(unique_prov_dict.values())

                    # Separate into healthy providers and quarantined providers
                    healthy_providers = []
                    quarantined_providers = []
                
                    for p in deduped_providers:
                        p_host, p_port, p_id, p_name = p[0], p[1], p[2], p[3]
                        if node.reputation.is_provider_quarantined(p_id, fname):
                            quarantined_providers.append(p)
                        else:
                            healthy_providers.append(p)
                
                    if healthy_providers:
                        h_names = []
                        for p in healthy_providers:
                            p_display = p[3] if (len(p) > 3 and p[3] and str(p[3]).strip() and p[3] != "Unknown") else f"Node_{p[1]}"
                            h_names.append(f"{p_display} ({p[2][:8]})")
                        st.caption(f"✅ Available from: {', '.join(h_names)}")
                    
                    if quarantined_providers:
                        q_names = []
                        for p in quarantined_providers:
                            p_display = p[3] if (len(p) > 3 and p[3] and str(p[3]).strip() and p[3] != "Unknown") else f"Node_{p[1]}"
                            q_names.append(f"{p_display} ({p[2][:8]})")
                        st.caption(f"🚫 Quarantined (Tampered): {', '.join(q_names)}")
                
                    # Check if file is completely blocked because no healthy providers remain
                    if not healthy_providers:
                        st.error("🚨 FILE COMPLETELY BLOCKED: All providers quarantined due to corrupted chunks.")
                    else:
                        # Note if any provider has low trust score
                        low_trust_providers = [p for p in healthy_providers if node.reputation.get_trust_score(p[2]) < 50]
                        if low_trust_providers:
                            lt = low_trust_providers[0]
                            lt_name = lt[3] if (len(lt) > 3 and lt[3] and str(lt[3]).strip() and lt[3] != "Unknown") else f"Node_{lt[1]}"
                            st.info(f"⚠️ Caution: Provider {lt_name} has low trust score ({node.reputation.get_trust_score(lt[2])}). Strict Zero-Trust verification active.")
                        
                        btn_label = f"Pull File from Swarm ({len(healthy_providers)} healthy provider{'s' if len(healthy_providers)>1 else ''})"
                        if st.button(btn_label, key=f"dl_{swarm_key}"):
                            target_fname = fname
                            if target_fname in local_files_set:
                                base, ext = os.path.splitext(fname)
                                target_fname = f"{base}_{expected_root[:8]}{ext}"

                            # Thread-safe asyncio execution dispatched to node's background event loop (F20)
                            providers_list = [(p[0], p[1], p[2], p[3]) for p in healthy_providers]
                            loop = getattr(node, 'loop', None)
                            success = False
                        
                            with st.spinner(f"Zero-Trust verifying and pulling {target_fname} ({total_chunks} chunks)..."):
                                try:
                                    if loop is not None and loop.is_running():
                                        future = asyncio.run_coroutine_threadsafe(
                                            node.download_file_from_swarm(
                                                target_fname, 
                                                providers_list, 
                                                expected_root, 
                                                total_chunks,
                                                file_id=expected_root
                                            ),
                                            loop
                                        )
                                        success = future.result(timeout=120.0)
                                    else:
                                        temp_loop = asyncio.new_event_loop()
                                        try:
                                            asyncio.set_event_loop(temp_loop)
                                            success = temp_loop.run_until_complete(
                                                node.download_file_from_swarm(
                                                    target_fname, 
                                                    providers_list, 
                                                    expected_root, 
                                                    total_chunks,
                                                    file_id=expected_root
                                                )
                                            )
                                        finally:
                                            temp_loop.close()
                                except Exception as err:
                                    st.error(f"Transfer error: {err}")
                        
                            if success:
                                st.session_state[f"download_status_{target_fname}"] = ("success", f"✅ Successfully downloaded and verified {target_fname}!")
                                node.scan_local_directory()
                                st.rerun()
                            else:
                                st.session_state[f"download_status_{target_fname}"] = ("error", f"❌ Failed to download {target_fname} from swarm (verification or network error).")
                                st.rerun()
