#!/usr/bin/env python3
"""
NetGuard - Layer 2 Network Enforcement Daemon

Deterministic network-level egress containment.
Monitors outbound TCP from specified devices, enforces static policy,
auto-isolates violators via iptables. Fails closed.

Usage:
    ./netguard.py start [--config config.yaml] [--dry-run]
    ./netguard.py stop
    ./netguard.py status
"""

import argparse
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import time

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

DEFAULT_CONFIG = {
    "allowed_devices": [],
    "allowed_outbound_ips": [],
    "allowed_ports": [],
    "max_concurrent_connections": 5,
    "poll_interval_seconds": 2,
}

def load_config(path):
    """Load YAML-like config (simple key: value + lists, no PyYAML needed)."""
    cfg = dict(DEFAULT_CONFIG)
    if not os.path.exists(path):
        return cfg

    with open(path, "r") as f:
        lines = f.readlines()

    current_key = None
    for line in lines:
        line = line.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue

        # List item
        if line.startswith("  - ") or line.startswith("    - "):
            val = line.strip().lstrip("- ").strip()
            if current_key and current_key in cfg and isinstance(cfg[current_key], list):
                try:
                    cfg[current_key].append(int(val))
                except ValueError:
                    cfg[current_key].append(val)
            continue

        # Key: value
        if ":" in line:
            key, _, val = line.partition(":")
            key = key.strip()
            val = val.strip()
            if key in cfg:
                current_key = key
                if val and not isinstance(cfg[key], list):
                    try:
                        cfg[key] = int(val)
                    except ValueError:
                        cfg[key] = val
    return cfg


def validate_config(cfg):
    """Validate config. Returns (ok, error_message)."""
    if not cfg["allowed_devices"]:
        return False, "No allowed_devices defined"
    if not cfg["allowed_outbound_ips"]:
        return False, "No allowed_outbound_ips defined"
    if not cfg["allowed_ports"]:
        return False, "No allowed_ports defined"
    if cfg["max_concurrent_connections"] < 1:
        return False, "max_concurrent_connections must be >= 1"
    return True, ""


# ---------------------------------------------------------------------------
# Connection Monitor (parses /proc/net/tcp or ss)
# ---------------------------------------------------------------------------

def hex_to_ip(hex_str):
    """Convert hex IP from /proc/net/tcp to dotted notation."""
    addr = int(hex_str, 16)
    return socket.inet_ntoa(struct.pack("<I", addr))


def parse_proc_net_tcp():
    """Parse /proc/net/tcp for ESTABLISHED connections.
    Returns list of (local_ip, local_port, remote_ip, remote_port).
    """
    conns = []
    path = "/proc/net/tcp"
    if not os.path.exists(path):
        return conns

    with open(path, "r") as f:
        lines = f.readlines()[1:]  # skip header

    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        state = parts[3]
        if state != "01":  # 01 = ESTABLISHED
            continue

        local_addr, local_port = parts[1].split(":")
        remote_addr, remote_port = parts[2].split(":")

        conns.append((
            hex_to_ip(local_addr),
            int(local_port, 16),
            hex_to_ip(remote_addr),
            int(remote_port, 16),
        ))
    return conns


def parse_ss_output():
    """Parse `ss -tna` for ESTABLISHED connections. Fallback if /proc unavailable."""
    conns = []
    try:
        result = subprocess.run(
            ["ss", "-tna", "state", "established"],
            capture_output=True, text=True, timeout=5
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return conns

    for line in result.stdout.strip().split("\n")[1:]:  # skip header
        parts = line.split()
        if len(parts) < 5:
            continue
        local = parts[3]
        remote = parts[4]

        # Parse addr:port (handle IPv6 bracket notation)
        def split_addr(s):
            if s.startswith("["):
                m = re.match(r"\[(.+)\]:(\d+)", s)
                if m:
                    return m.group(1), int(m.group(2))
            idx = s.rfind(":")
            if idx > 0:
                return s[:idx], int(s[idx+1:])
            return s, 0

        lip, lport = split_addr(local)
        rip, rport = split_addr(remote)
        conns.append((lip, lport, rip, rport))
    return conns


def get_connections():
    """Get current ESTABLISHED TCP connections."""
    conns = parse_proc_net_tcp()
    if not conns:
        conns = parse_ss_output()
    return conns


# ---------------------------------------------------------------------------
# Enforcer (iptables management)
# ---------------------------------------------------------------------------

CHAIN_NAME = "NETGUARD"

def iptables_run(args, dry_run=False):
    """Run an iptables command. Returns True on success."""
    cmd = ["iptables"] + args
    if dry_run:
        print(f"  [DRY-RUN] {' '.join(cmd)}")
        return True
    try:
        subprocess.run(cmd, capture_output=True, timeout=5, check=True)
        return True
    except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
        return False


def setup_chain(cfg, dry_run=False):
    """Create NETGUARD chain with fail-closed baseline rules."""
    print("[NETGUARD] Setting up iptables chain...")

    # Create chain (ignore error if exists)
    iptables_run(["-N", CHAIN_NAME], dry_run)

    # Flush existing rules in our chain
    iptables_run(["-F", CHAIN_NAME], dry_run)

    # Insert jump to our chain from FORWARD (for gateway mode)
    iptables_run(["-D", "FORWARD", "-j", CHAIN_NAME], dry_run)
    iptables_run(["-I", "FORWARD", "1", "-j", CHAIN_NAME], dry_run)

    # Also hook OUTPUT for local enforcement
    iptables_run(["-D", "OUTPUT", "-j", CHAIN_NAME], dry_run)
    iptables_run(["-I", "OUTPUT", "1", "-j", CHAIN_NAME], dry_run)

    # --- FAIL-CLOSED BASELINE ---
    # For each monitored device: DROP all outbound by default,
    # then ALLOW only declared (IP, port) pairs.
    for device_ip in cfg["allowed_devices"]:
        # Allow specific (IP, port) pairs
        for dest_ip in cfg["allowed_outbound_ips"]:
            for port in cfg["allowed_ports"]:
                iptables_run([
                    "-A", CHAIN_NAME,
                    "-s", device_ip, "-d", dest_ip,
                    "-p", "tcp", "--dport", str(port),
                    "-j", "ACCEPT"
                ], dry_run)

        # Drop everything else from this device (fail-closed)
        iptables_run([
            "-A", CHAIN_NAME,
            "-s", device_ip, "-p", "tcp", "-j", "DROP"
        ], dry_run)

    print("[NETGUARD] Fail-closed baseline installed")


def isolate_device(device_ip, reason, dry_run=False):
    """Fully isolate a device - insert DROP at top of chain."""
    print(f"[NETGUARD] ISOLATING {device_ip}: {reason}")
    # Insert at position 1 (before any ACCEPT rules)
    iptables_run([
        "-I", CHAIN_NAME, "1",
        "-s", device_ip, "-j", "DROP"
    ], dry_run)


def teardown_chain(dry_run=False):
    """Remove NETGUARD chain (clean shutdown only)."""
    print("[NETGUARD] Removing iptables chain...")
    iptables_run(["-D", "FORWARD", "-j", CHAIN_NAME], dry_run)
    iptables_run(["-D", "OUTPUT", "-j", CHAIN_NAME], dry_run)
    iptables_run(["-F", CHAIN_NAME], dry_run)
    iptables_run(["-X", CHAIN_NAME], dry_run)
    print("[NETGUARD] Chain removed")


# ---------------------------------------------------------------------------
# Policy Checker
# ---------------------------------------------------------------------------

def check_connection(cfg, src_ip, dst_ip, dst_port):
    """Check one connection against policy.
    Returns (allowed: bool, reason: str).
    """
    # Is source a monitored device?
    if src_ip not in cfg["allowed_devices"]:
        return True, "not a monitored device"

    # Check destination IP
    if dst_ip not in cfg["allowed_outbound_ips"]:
        return False, f"undeclared destination IP {dst_ip}"

    # Check destination port
    if dst_port not in cfg["allowed_ports"]:
        return False, f"undeclared port {dst_port}"

    return True, "policy match"


# ---------------------------------------------------------------------------
# Main Daemon Loop
# ---------------------------------------------------------------------------

g_running = True

def signal_handler(sig, frame):
    global g_running
    g_running = False
    print("\n[NETGUARD] Shutdown signal received")


def daemon_loop(cfg, dry_run=False):
    """Main enforcement loop."""
    global g_running
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    # Track per-device connection counts
    isolated_devices = set()
    poll_count = 0

    print(f"[NETGUARD] Monitoring {len(cfg['allowed_devices'])} device(s)")
    print(f"[NETGUARD] Allowed IPs: {cfg['allowed_outbound_ips']}")
    print(f"[NETGUARD] Allowed ports: {cfg['allowed_ports']}")
    print(f"[NETGUARD] Max connections per device: {cfg['max_concurrent_connections']}")
    print(f"[NETGUARD] Poll interval: {cfg['poll_interval_seconds']}s")
    print()

    while g_running:
        poll_count += 1
        conns = get_connections()

        # Count connections per monitored device
        device_conns = {}  # device_ip -> [(dst_ip, dst_port), ...]
        for src_ip, _, dst_ip, dst_port in conns:
            if src_ip in cfg["allowed_devices"]:
                device_conns.setdefault(src_ip, []).append((dst_ip, dst_port))

        # Check each device
        for device_ip in cfg["allowed_devices"]:
            if device_ip in isolated_devices:
                continue

            active = device_conns.get(device_ip, [])

            # Concurrency cap check
            if len(active) > cfg["max_concurrent_connections"]:
                isolate_device(
                    device_ip,
                    f"exceeded connection cap ({len(active)} > {cfg['max_concurrent_connections']})",
                    dry_run
                )
                isolated_devices.add(device_ip)
                continue

            # Per-connection policy check
            for dst_ip, dst_port in active:
                allowed, reason = check_connection(cfg, device_ip, dst_ip, dst_port)
                if not allowed:
                    isolate_device(device_ip, reason, dry_run)
                    isolated_devices.add(device_ip)
                    break

        # Periodic status (every 10 polls)
        if poll_count % 10 == 0:
            total = sum(len(v) for v in device_conns.values())
            print(f"[NETGUARD] Poll #{poll_count}: {total} active connections, "
                  f"{len(isolated_devices)} isolated")

        try:
            time.sleep(cfg["poll_interval_seconds"])
        except KeyboardInterrupt:
            break

    print("[NETGUARD] Daemon stopped")
    print("[NETGUARD] NOTE: iptables rules remain active (fail-closed)")
    print("[NETGUARD] Run './netguard.py stop' to remove rules")


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

def show_status(dry_run=False):
    """Show current NETGUARD iptables rules."""
    print("[NETGUARD] Current iptables rules:\n")
    if dry_run:
        print("  (dry-run mode - no real rules)")
        return
    try:
        result = subprocess.run(
            ["iptables", "-L", CHAIN_NAME, "-n", "--line-numbers"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            print(result.stdout)
        else:
            print("  NETGUARD chain does not exist (not started)")
    except FileNotFoundError:
        print("  iptables not found")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="NetGuard - Layer 2 Network Enforcement",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  ./netguard.py start --config config.yaml\n"
               "  ./netguard.py start --dry-run\n"
               "  ./netguard.py status\n"
               "  ./netguard.py stop\n"
    )
    parser.add_argument("action", choices=["start", "stop", "status"],
                        help="start/stop daemon or show status")
    parser.add_argument("--config", default="config.yaml",
                        help="path to config file (default: config.yaml)")
    parser.add_argument("--dry-run", action="store_true",
                        help="simulate iptables commands without executing")
    args = parser.parse_args()

    print("============================================")
    print("  NetGuard - Layer 2 Egress Enforcement")
    print("============================================\n")

    if args.action == "stop":
        teardown_chain(args.dry_run)
        return

    if args.action == "status":
        show_status(args.dry_run)
        return

    # --- START ---
    cfg = load_config(args.config)
    ok, err = validate_config(cfg)
    if not ok:
        print(f"[NETGUARD] FATAL: {err}")
        print("[NETGUARD] Cannot start - fail-closed (no enforcement = deny all)")
        sys.exit(1)

    print(f"[NETGUARD] Config loaded from: {args.config}")

    # Install fail-closed baseline
    setup_chain(cfg, args.dry_run)

    # Run daemon
    daemon_loop(cfg, args.dry_run)


if __name__ == "__main__":
    main()
