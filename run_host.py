#!/usr/bin/env python3
"""
Zero-Trust P2P Network — Local Multi-Tab Swarm Launcher
Starts the local Swarm Hub on 127.0.0.1 so you can run Node 1, Node 2, Node 3, ...
in separate browser tabs on this single machine with zero IP/Wi-Fi configuration.
"""

import argparse
import os
import socket
import subprocess
import sys
import time
import webbrowser

# Add project root to sys.path
sys.path.append(os.path.abspath(os.path.dirname(__file__)))
from src.core.swarm_hub import get_free_port, purge_stale_registry_ports


def _is_port_listening(host: str, port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.2)
            return s.connect_ex((host, port)) == 0
    except Exception:
        return False


def print_banner(web_port: int, tabs: int):
    local_url = f"http://localhost:{web_port}"
    border = "=" * 68
    print("\n" + border)
    print("  🛡️   ZERO-TRUST P2P — LOCAL MULTI-TAB SWARM")
    print(border)
    print(f"  💻  Local Swarm URL:        {local_url}")
    print(f"  🔒  P2P Mesh Binding:       127.0.0.1 (Ports 8020..8950)")
    print(f"  📑  Browser Tabs to Open:   {tabs}")
    print(border)
    print("  👉  How to run multiple nodes locally:")
    print(f"      • Tab 1 (Node_1): {local_url}")
    print(f"      • Tab 2 (Node_2): Open {local_url} in a second tab")
    print("        (or click '➕ Open New Node Tab' inside the dashboard!)")
    print("      • Tip: Run `python run_local.py --tabs 3` to open 3 tabs at once.")
    print(border + "\n")


def main():
    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = argparse.ArgumentParser(description="Start Zero-Trust P2P Local Multi-Tab Swarm")
    parser.add_argument("--port", type=int, default=8500, help="Streamlit UI port (default: 8500)")
    parser.add_argument("--tabs", type=int, default=2, help="Number of browser tabs to open automatically (default: 2)")
    args = parser.parse_args()

    purge_stale_registry_ports()

    web_port = args.port
    if _is_port_listening("127.0.0.1", web_port):
        web_port = get_free_port(8500, 8600)

    tabs = max(1, min(10, int(args.tabs)))
    print_banner(web_port, tabs)

    dashboard_path = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "src", "app", "dashboard.py")
    )

    env = os.environ.copy()
    env["SWARM_HUB_MODE"] = "1"
    env["LOCAL_HUB_MODE"] = "1"
    env["STREAMLIT_PORT"] = str(web_port)
    env["P2P_HOST"] = "127.0.0.1"
    env["P2P_ADVERTISE_HOST"] = "127.0.0.1"
    env["P2P_ENABLE_DISCOVERY"] = "0"
    env["AUTO_DISCOVERY"] = "0"

    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        dashboard_path,
        "--server.port",
        str(web_port),
        "--server.address",
        "127.0.0.1",
        "--server.headless",
        "true",
        "--server.enableCORS",
        "false",
        "--server.enableXsrfProtection",
        "false",
        "--server.enableWebsocketCompression",
        "false",
        "--browser.gatherUsageStats",
        "false",
    ]

    print("🚀 Launching Local Multi-Tab Swarm server...")
    proc = subprocess.Popen(cmd, env=env)

    # Wait until Streamlit server is ready before opening browser tab(s)
    local_url = f"http://localhost:{web_port}"
    deadline = time.time() + 12.0
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if _is_port_listening("127.0.0.1", web_port):
            break
        time.sleep(0.25)

    if proc.poll() is None:
        for i in range(tabs):
            tab_url = f"{local_url}/?autostart=Node_{i + 1}"
            try:
                webbrowser.open_new_tab(tab_url)
            except Exception:
                pass
            if i + 1 < tabs:
                time.sleep(0.6)

    print(f"\n[+] Local Swarm is active at {local_url}. Press Ctrl+C in this terminal to stop all nodes.\n")

    try:
        proc.wait()
    except KeyboardInterrupt:
        print("\n\nShutting down Zero-Trust P2P Local Swarm...")
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        purge_stale_registry_ports()
        print("✅ Local Swarm cleanly stopped.")


if __name__ == "__main__":
    main()
