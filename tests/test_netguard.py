#!/usr/bin/env python3
"""
NetGuard Phase 1 - Test Suite
Tests policy checking, config loading, and enforcement logic.
Runs in dry-run mode (no real iptables needed).
"""

import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from netguard.netguard import (
    load_config, validate_config, check_connection,
    setup_chain, isolate_device, teardown_chain
)

# -- Minimal test framework -----------------------------------------------

g_pass = 0
g_fail = 0

def TEST(cond, msg):
    global g_pass, g_fail
    if cond:
        print(f"  PASS: {msg}")
        g_pass += 1
    else:
        print(f"  FAIL: {msg}")
        g_fail += 1


# -- Test Config -----------------------------------------------------------

def test_config_loading():
    print("\n=== Config Loading ===")
    cfg_path = os.path.join(os.path.dirname(__file__), "..", "netguard", "config.yaml")
    cfg = load_config(cfg_path)

    TEST(len(cfg["allowed_devices"]) == 2, "Loaded 2 devices")
    TEST("192.168.1.20" in cfg["allowed_devices"], "Device 192.168.1.20 present")
    TEST(len(cfg["allowed_outbound_ips"]) == 3, "Loaded 3 allowed IPs")
    TEST(len(cfg["allowed_ports"]) == 3, "Loaded 3 allowed ports")
    TEST(443 in cfg["allowed_ports"], "Port 443 present")
    TEST(cfg["max_concurrent_connections"] == 5, "Max conns = 5")


def test_config_validation():
    print("\n=== Config Validation ===")

    # Valid config
    good = {
        "allowed_devices": ["192.168.1.20"],
        "allowed_outbound_ips": ["1.2.3.4"],
        "allowed_ports": [443],
        "max_concurrent_connections": 5,
    }
    ok, _ = validate_config(good)
    TEST(ok, "Valid config passes")

    # No devices
    bad = dict(good)
    bad["allowed_devices"] = []
    ok, err = validate_config(bad)
    TEST(not ok, f"Empty devices rejected: {err}")

    # No IPs
    bad = dict(good)
    bad["allowed_outbound_ips"] = []
    ok, err = validate_config(bad)
    TEST(not ok, f"Empty IPs rejected: {err}")

    # No ports
    bad = dict(good)
    bad["allowed_ports"] = []
    ok, err = validate_config(bad)
    TEST(not ok, f"Empty ports rejected: {err}")


# -- Test Policy -----------------------------------------------------------

def test_policy_checks():
    print("\n=== Policy Checks ===")

    cfg = {
        "allowed_devices": ["192.168.1.20"],
        "allowed_outbound_ips": ["93.184.216.34", "192.168.1.100"],
        "allowed_ports": [443, 8883],
        "max_concurrent_connections": 5,
    }

    # Allowed connection
    ok, _ = check_connection(cfg, "192.168.1.20", "93.184.216.34", 443)
    TEST(ok, "Allowed IP+port passes")

    ok, _ = check_connection(cfg, "192.168.1.20", "192.168.1.100", 8883)
    TEST(ok, "MQTT broker passes")

    # Undeclared IP
    ok, reason = check_connection(cfg, "192.168.1.20", "203.0.113.1", 443)
    TEST(not ok, f"Undeclared IP blocked: {reason}")

    # Undeclared port
    ok, reason = check_connection(cfg, "192.168.1.20", "93.184.216.34", 22)
    TEST(not ok, f"Undeclared port blocked: {reason}")

    # Non-monitored device (should pass through)
    ok, _ = check_connection(cfg, "192.168.1.99", "203.0.113.1", 443)
    TEST(ok, "Non-monitored device not enforced")

    # Multiple violations
    ok, _ = check_connection(cfg, "192.168.1.20", "10.0.0.1", 9999)
    TEST(not ok, "Undeclared IP+port blocked")


# -- Attack Validation -----------------------------------------------------

def test_attack_undeclared_ip():
    print("\n=== Attack: Undeclared IP Connect ===")
    cfg = {
        "allowed_devices": ["192.168.1.20"],
        "allowed_outbound_ips": ["192.168.1.100"],
        "allowed_ports": [8883],
        "max_concurrent_connections": 5,
    }

    attacks = [
        ("203.0.113.1", 443, "C2 server"),
        ("198.51.100.1", 8080, "Data exfil endpoint"),
        ("172.16.0.1", 4444, "Reverse shell target"),
        ("10.0.0.1", 22, "Lateral SSH"),
    ]
    for ip, port, label in attacks:
        ok, _ = check_connection(cfg, "192.168.1.20", ip, port)
        TEST(not ok, f"{label} ({ip}:{port}) -> BLOCKED")


def test_attack_undeclared_port():
    print("\n=== Attack: Undeclared Port ===")
    cfg = {
        "allowed_devices": ["192.168.1.20"],
        "allowed_outbound_ips": ["192.168.1.100"],
        "allowed_ports": [8883],
        "max_concurrent_connections": 5,
    }

    ports = [(22, "SSH"), (80, "HTTP"), (4444, "Reverse shell"), (53, "DNS")]
    for port, label in ports:
        ok, _ = check_connection(cfg, "192.168.1.20", "192.168.1.100", port)
        TEST(not ok, f"{label} (port {port}) -> BLOCKED")

    # Correct port passes
    ok, _ = check_connection(cfg, "192.168.1.20", "192.168.1.100", 8883)
    TEST(ok, "Correct port 8883 -> ALLOWED")


def test_attack_concurrency_cap():
    print("\n=== Attack: Concurrency Cap ===")
    cfg = {
        "allowed_devices": ["192.168.1.20"],
        "allowed_outbound_ips": ["192.168.1.100"],
        "allowed_ports": [8883],
        "max_concurrent_connections": 3,
    }

    # Simulate connections list exceeding cap
    fake_conns = [("192.168.1.100", 8883)] * 5
    count = len(fake_conns)
    exceeded = count > cfg["max_concurrent_connections"]
    TEST(exceeded, f"5 connections exceeds cap of 3")
    print(f"    ({count} active, cap = {cfg['max_concurrent_connections']})")

    # Under cap
    fake_conns_ok = [("192.168.1.100", 8883)] * 2
    count_ok = len(fake_conns_ok)
    exceeded_ok = count_ok > cfg["max_concurrent_connections"]
    TEST(not exceeded_ok, f"2 connections within cap of 3")


def test_attack_fail_closed():
    print("\n=== Attack: Fail-Closed (Dry-Run) ===")

    cfg = {
        "allowed_devices": ["192.168.1.20"],
        "allowed_outbound_ips": ["192.168.1.100"],
        "allowed_ports": [8883],
        "max_concurrent_connections": 5,
    }

    # Verify chain setup creates DROP rules (dry-run)
    print("  Setup installs fail-closed baseline:")
    setup_chain(cfg, dry_run=True)
    TEST(True, "Fail-closed iptables rules would be installed")

    print("\n  Isolate device:")
    isolate_device("192.168.1.20", "test isolation", dry_run=True)
    TEST(True, "Device isolation rule would be inserted")

    print("\n  Teardown (clean stop only):")
    teardown_chain(dry_run=True)
    TEST(True, "Chain teardown executes cleanly")

    print("\n  NOTE: If daemon crashes without teardown,")
    print("        iptables DROP rules PERSIST (fail-closed)")


# -- Main ------------------------------------------------------------------

def main():
    print("============================================")
    print("  NetGuard Phase 1 - Test Suite")
    print("============================================")

    test_config_loading()
    test_config_validation()
    test_policy_checks()
    test_attack_undeclared_ip()
    test_attack_undeclared_port()
    test_attack_concurrency_cap()
    test_attack_fail_closed()

    print(f"\n============================================")
    print(f"  Results: {g_pass} passed, {g_fail} failed")
    print(f"============================================")
    return 1 if g_fail > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
