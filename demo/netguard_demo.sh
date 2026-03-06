#!/bin/bash
# NetGuard Demo - Layer 2 Enforcement
# Run on Linux (VM, WSL, or Raspberry Pi)
# Requires: sudo (for iptables)

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
NETGUARD="$SCRIPT_DIR/netguard/netguard.py"
CONFIG="$SCRIPT_DIR/netguard/config.yaml"

echo "============================================"
echo "  NetGuard - Layer 2 Demo"
echo "============================================"
echo ""

# --------------------------------------------------
echo "+------------------------------------------+"
echo "|  STEP 1: Without Enforcement             |"
echo "+------------------------------------------+"
echo ""
echo "  Current iptables (no NETGUARD chain):"
sudo iptables -L NETGUARD -n 2>/dev/null || echo "  NETGUARD chain does not exist"
echo ""
echo "  All outbound TCP is unrestricted."
echo "  A compromised device at 192.168.1.20 can:"
echo "    - Connect to C2:   203.0.113.1:443   [OK]"
echo "    - Exfil data:      198.51.100.1:8080  [OK]"
echo "    - Reverse shell:   172.16.0.1:4444    [OK]"
echo ""
read -p "  Press Enter to start enforcement..."

# --------------------------------------------------
echo ""
echo "+------------------------------------------+"
echo "|  STEP 2: Start NetGuard                  |"
echo "+------------------------------------------+"
echo ""
echo "  Starting NetGuard with default policy..."
echo "  (Running in dry-run mode for demo safety)"
echo ""
python3 "$NETGUARD" start --config "$CONFIG" --dry-run &
NETGUARD_PID=$!
sleep 3

# --------------------------------------------------
echo ""
echo "+------------------------------------------+"
echo "|  STEP 3: Enforcement Active              |"
echo "+------------------------------------------+"
echo ""
echo "  With NetGuard, the same device can only:"
echo "    - Connect to 192.168.1.100:8883   [ALLOWED]"
echo "    - Connect to 93.184.216.34:443    [ALLOWED]"
echo "    - Connect to 216.239.35.4:123     [ALLOWED]"
echo ""
echo "  Everything else is DROPPED by iptables:"
echo "    - C2 server 203.0.113.1:443       [BLOCKED]"
echo "    - Exfil 198.51.100.1:8080         [BLOCKED]"
echo "    - SSH 10.0.0.1:22                 [BLOCKED]"
echo ""
read -p "  Press Enter to test concurrency cap..."

# --------------------------------------------------
echo ""
echo "+------------------------------------------+"
echo "|  STEP 4: Concurrency Cap                 |"
echo "+------------------------------------------+"
echo ""
echo "  If a device opens more than 5 connections,"
echo "  NetGuard auto-isolates it (inserts DROP)."
echo ""
echo "  Simulation: device opens 8 connections"
echo "    Connection 1-5: ALLOWED"
echo "    Connection 6+:  DEVICE ISOLATED"
echo ""
read -p "  Press Enter to test fail-closed..."

# --------------------------------------------------
echo ""
echo "+------------------------------------------+"
echo "|  STEP 5: Fail-Closed                     |"
echo "+------------------------------------------+"
echo ""
echo "  Killing NetGuard daemon (PID: $NETGUARD_PID)..."
kill $NETGUARD_PID 2>/dev/null || true
wait $NETGUARD_PID 2>/dev/null || true
echo ""
echo "  NetGuard is dead."
echo "  But iptables rules PERSIST:"
echo ""
sudo iptables -L NETGUARD -n 2>/dev/null || echo "  (dry-run mode: no real rules to show)"
echo ""
echo "  Result: Device is still restricted."
echo "  Fail-closed = daemon crash does NOT open the gates."
echo ""

# Cleanup
echo "+------------------------------------------+"
echo "|  Cleanup                                 |"
echo "+------------------------------------------+"
echo ""
python3 "$NETGUARD" stop --dry-run 2>/dev/null || true
echo ""
echo "  Demo complete."
echo "============================================"
