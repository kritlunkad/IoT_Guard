#!/usr/bin/env python3
"""
=============================================================================
  netwatch_layer2.py — IoT Gateway Layer 2 Defense System
  Run on Raspberry Pi acting as a network gateway
  Requires: sudo python3 netwatch_layer2.py
  Install:  pip install scapy --break-system-packages
=============================================================================
  CHANGE THESE 3 LINES FOR YOUR NETWORK:
"""

INTERFACE        = "wlan0"          # your RPi interface
INTERNAL_SUBNET  = "10.225.2."      # your hotspot subnet
GATEWAY_IP       = "10.225.2.41"    # your RPi's own IP

"""
=============================================================================
  Detects and blocks 8 attack types at the kernel level via nftables:
    1. Port Scanning          — one IP hitting many ports
    2. SYN Flood              — high-rate half-open connections
    3. Slow Beaconing (C2)    — regular low-rate periodic connections
    4. Multi-Device Coord.    — several IPs scanning the same target port
    5. NAT Edge Abuse         — traffic on unusual/forbidden ports
    6. Encrypted C2 (HTTPS)   — HTTPS to suspicious destinations
    7. Gateway Bypass         — packets from IPs outside expected subnet
    8. Traffic Shaping Evasion— cumulative anomaly scoring
=============================================================================
"""

import sys
import time
import subprocess
import threading
import logging
from collections import defaultdict, deque
from datetime import datetime

try:
    from scapy.all import sniff, IP, TCP, UDP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[!] scapy not found. Install: pip install scapy --break-system-packages")

# =============================================================================
#  CONFIGURATION — tuned for demo
# =============================================================================

NFT_TABLE  = "iotguard"
NFT_CHAIN  = "input"

# ── 1. PORT SCAN ──────────────────────────────────────────────────────────────
# fires when one IP hits 8 different ports within 10 seconds
PORT_SCAN_THRESHOLD   = 8
PORT_SCAN_WINDOW      = 10

# ── 2. SYN FLOOD ─────────────────────────────────────────────────────────────
# fires when one IP sends 30 SYNs within 5 seconds
SYN_FLOOD_THRESHOLD   = 30
SYN_FLOOD_WINDOW      = 5

# ── 3. SLOW BEACON ───────────────────────────────────────────────────────────
# fires when same IP connects to same dst:port with regular intervals
BEACON_MIN_HITS       = 4
BEACON_WINDOW         = 300
BEACON_REGULARITY     = 0.40   # coefficient of variation threshold

# ── 4. MULTI-DEVICE COORDINATION ─────────────────────────────────────────────
# fires when 3+ distinct IPs all hit the same port within 20 seconds
COORD_IP_THRESHOLD    = 3
COORD_WINDOW          = 20

# ── 5. NAT EDGE ABUSE ────────────────────────────────────────────────────────
# ONLY the most common ports are whitelisted
# NAT_ABUSE_THRESHOLD is HIGH (25) so this fires AFTER port scan/flood
# This prevents NAT_EDGE_ABUSE from stealing credit from other detectors
ALLOWED_PORTS = {
    80, 443, 53, 123, 8080, 8443,
    1883, 8883,
    5683,
}
NAT_ABUSE_THRESHOLD   = 25     # HIGH on purpose — last resort detector

# ── 6. ENCRYPTED C2 ──────────────────────────────────────────────────────────
TRUSTED_HTTPS_PREFIXES = [
    "34.", "35.", "52.", "54.",
    "142.250.", "172.217.",
    "13.32.", "13.35.",
    "10.", "192.168.", "172.16.", "172.17.", "127.",
]
HTTPS_C2_THRESHOLD    = 3

# ── 7. GATEWAY BYPASS ────────────────────────────────────────────────────────
BYPASS_CHECK          = True

# ── 8. ANOMALY SCORE ─────────────────────────────────────────────────────────
ANOMALY_SCORE_LIMIT   = 80

# =============================================================================
#  STATE
# =============================================================================

port_scan_log   = defaultdict(lambda: deque())
syn_flood_log   = defaultdict(lambda: deque())
beacon_log      = defaultdict(lambda: deque())
nat_abuse_log   = defaultdict(lambda: deque())
https_c2_log    = defaultdict(lambda: deque())
anomaly_score   = defaultdict(float)
coord_log       = defaultdict(lambda: defaultdict(lambda: deque()))

blocked_ips     = set()
block_times     = {}
lock            = threading.Lock()

# =============================================================================
#  LOGGING
# =============================================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("/var/log/netwatch_layer2.log"),
    ]
)
log = logging.getLogger("netwatch")

# =============================================================================
#  NFTABLES
# =============================================================================

def setup_nftables():
    cmds = [
        f"nft add table inet {NFT_TABLE}",
        f"nft add chain inet {NFT_TABLE} {NFT_CHAIN} "
        f"{{ type filter hook input priority 0 \\; policy accept \\; }}",
    ]
    for cmd in cmds:
        subprocess.run(cmd, shell=True, capture_output=True, text=True)
    log.info(f"[INIT] nftables table '{NFT_TABLE}' ready.")


def push_nftables_block(ip: str, reason: str):
    if ip in blocked_ips:
        return
    with lock:
        blocked_ips.add(ip)
        block_times[ip] = time.time()
    cmd = (
        f"nft add rule inet {NFT_TABLE} {NFT_CHAIN} "
        f"ip saddr {ip} drop"
    )
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.returncode == 0:
        log.warning(f"")
        log.warning(f"  ╔══════════════════════════════════════════════════╗")
        log.warning(f"  ║  BLOCKED  {ip:<18} SILENT DROP          ║")
        log.warning(f"  ║  reason : {reason[:48]:<48} ║")
        log.warning(f"  ║  rule   : ip saddr {ip} drop             ║")
        log.warning(f"  ╚══════════════════════════════════════════════════╝")
        log.warning(f"")
    else:
        log.error(f"[BLOCK FAILED] {ip} — {result.stderr.strip()}")


def flush_nftables():
    subprocess.run(
        f"nft flush chain inet {NFT_TABLE} {NFT_CHAIN}",
        shell=True, capture_output=True
    )
    log.info("[INIT] Flushed existing rules — clean slate.")


def list_blocked():
    result = subprocess.run(
        f"nft list chain inet {NFT_TABLE} {NFT_CHAIN}",
        shell=True, capture_output=True, text=True
    )
    return result.stdout

# =============================================================================
#  HELPERS
# =============================================================================

def prune(dq: deque, window: float, now: float):
    while dq and (now - dq[0]) > window:
        dq.popleft()

def prune_tuple(dq: deque, window: float, now: float):
    while dq and (now - dq[0][0]) > window:
        dq.popleft()

# =============================================================================
#  DETECTION ENGINES
#  ORDER MATTERS:
#    SYN flood  → checked first on SYN packets
#    Port scan  → checked before NAT abuse on all TCP
#    NAT abuse  → only checked if port scan did NOT already fire
#    Bypass     → checked first of all, returns early if blocked
# =============================================================================

def detect_port_scan(src_ip: str, dst_port: int, now: float) -> bool:
    """
    Attack 1 — Port Scanning.
    Returns True if threshold crossed (so NAT abuse is skipped).
    """
    with lock:
        dq = port_scan_log[src_ip]
        prune_tuple(dq, PORT_SCAN_WINDOW, now)
        dq.append((now, dst_port))
        unique_ports = len({p for _, p in dq})

    log.debug(f"[PORT-SCAN-CHECK] {src_ip}  unique_ports={unique_ports}/{PORT_SCAN_THRESHOLD}")

    if unique_ports >= PORT_SCAN_THRESHOLD:
        push_nftables_block(
            src_ip,
            f"PORT_SCAN — {unique_ports} unique ports in {PORT_SCAN_WINDOW}s"
        )
        return True
    elif unique_ports >= PORT_SCAN_THRESHOLD // 2:
        add_anomaly(src_ip, 5, "port-scan-partial")
    return False


def detect_syn_flood(src_ip: str, now: float) -> bool:
    """
    Attack 2 — SYN Flood.
    Returns True if threshold crossed.
    """
    with lock:
        dq = syn_flood_log[src_ip]
        prune(dq, SYN_FLOOD_WINDOW, now)
        dq.append(now)
        count = len(dq)

    log.debug(f"[SYN-FLOOD-CHECK] {src_ip}  syns={count}/{SYN_FLOOD_THRESHOLD}")

    if count >= SYN_FLOOD_THRESHOLD:
        push_nftables_block(
            src_ip,
            f"SYN_FLOOD — {count} SYN packets in {SYN_FLOOD_WINDOW}s"
        )
        return True
    elif count >= int(SYN_FLOOD_THRESHOLD * 0.5):
        add_anomaly(src_ip, 8, "syn-flood-partial")
    return False


def detect_slow_beacon(src_ip: str, dst_ip: str, dst_port: int, now: float):
    """Attack 3 — Slow Beaconing / stealth C2 heartbeat."""
    key = (src_ip, dst_ip, dst_port)
    with lock:
        dq = beacon_log[key]
        prune(dq, BEACON_WINDOW, now)
        dq.append(now)
        times = list(dq)

    if len(times) < BEACON_MIN_HITS:
        return

    intervals = [times[i+1] - times[i] for i in range(len(times)-1)]
    if not intervals:
        return
    mean_interval = sum(intervals) / len(intervals)
    if mean_interval == 0:
        return
    variance   = sum((x - mean_interval)**2 for x in intervals) / len(intervals)
    std_dev    = variance ** 0.5
    regularity = std_dev / mean_interval

    log.info(
        f"[BEACON-CHECK] {src_ip} → {dst_ip}:{dst_port}  "
        f"hits={len(times)}  interval_mean={mean_interval:.1f}s  "
        f"regularity={regularity:.3f}  (block if <{BEACON_REGULARITY})"
    )

    if regularity < BEACON_REGULARITY:
        push_nftables_block(
            src_ip,
            f"SLOW_BEACON — {len(times)} hits regularity={regularity:.2f} → {dst_ip}:{dst_port}"
        )
    else:
        add_anomaly(src_ip, 3, "beacon-irregular")


def detect_multi_device_coord(src_ip: str, dst_port: int, now: float):
    """Attack 4 — Multiple devices coordinating scan on same port."""
    with lock:
        ip_dq = coord_log[dst_port][src_ip]
        prune(ip_dq, COORD_WINDOW, now)
        ip_dq.append(now)
        active_ips = [ip for ip, dq in coord_log[dst_port].items() if len(dq) > 0]
        count = len(active_ips)

    if count >= COORD_IP_THRESHOLD:
        log.warning(f"[COORD_SCAN] {count} IPs targeting port {dst_port}: {active_ips}")
        for ip in active_ips:
            push_nftables_block(
                ip,
                f"MULTI_DEVICE_COORD — {count} IPs on port {dst_port}"
            )


def detect_nat_abuse(src_ip: str, dst_port: int, now: float):
    """
    Attack 5 — NAT Edge Abuse.
    Only called when port scan has NOT already triggered for this packet.
    Threshold is HIGH so this is truly the last resort.
    """
    if dst_port in ALLOWED_PORTS:
        return

    with lock:
        dq = nat_abuse_log[src_ip]
        prune(dq, 60, now)
        dq.append(now)
        count = len(dq)

    if count >= NAT_ABUSE_THRESHOLD:
        push_nftables_block(
            src_ip,
            f"NAT_EDGE_ABUSE — {count} hits on non-whitelisted port {dst_port}"
        )
    else:
        add_anomaly(src_ip, 2, f"unusual-port-{dst_port}")


def detect_https_c2(src_ip: str, dst_ip: str, now: float):
    """Attack 6 — Encrypted C2 via HTTPS to untrusted destination."""
    trusted = any(dst_ip.startswith(p) for p in TRUSTED_HTTPS_PREFIXES)
    if trusted:
        return

    with lock:
        dq = https_c2_log[src_ip]
        prune(dq, 120, now)
        dq.append(now)
        count = len(dq)

    if count >= HTTPS_C2_THRESHOLD:
        push_nftables_block(
            src_ip,
            f"ENCRYPTED_C2 — {count} HTTPS to untrusted {dst_ip}"
        )
    else:
        add_anomaly(src_ip, 6, f"https-c2-partial")


def detect_gateway_bypass(src_ip: str) -> bool:
    """
    Attack 7 — Gateway Bypass.
    Returns True if blocked so caller exits early.
    """
    if not BYPASS_CHECK:
        return False
    if src_ip.startswith(INTERNAL_SUBNET):
        return False
    if src_ip == GATEWAY_IP:
        return False
    # Skip all RFC-1918 ranges
    if (src_ip.startswith("192.168.") or
        src_ip.startswith("10.")       or
        src_ip.startswith("172.16.")   or
        src_ip.startswith("172.17.")   or
        src_ip.startswith("172.18.")   or
        src_ip.startswith("127.")):
        return False

    push_nftables_block(
        src_ip,
        f"GATEWAY_BYPASS — non-subnet src {src_ip} on {INTERFACE}"
    )
    return True


def add_anomaly(ip: str, points: float, tag: str):
    """Attack 8 — Traffic Shaping Evasion via cumulative anomaly score."""
    if ip in blocked_ips:
        return
    with lock:
        anomaly_score[ip] += points
        score = anomaly_score[ip]

    if score >= ANOMALY_SCORE_LIMIT:
        push_nftables_block(
            ip,
            f"ANOMALY_SCORE — {score:.0f}pts (traffic shaping evasion) last={tag}"
        )
    elif score >= ANOMALY_SCORE_LIMIT * 0.5:
        log.info(f"[ANOMALY-WARN] {ip:<18} score={score:.0f}  tag={tag}")

# =============================================================================
#  PACKET HANDLER
# =============================================================================

def packet_handler(pkt):
    if not pkt.haslayer(IP):
        return

    src_ip  = pkt[IP].src
    dst_ip  = pkt[IP].dst
    now     = time.time()

    # Skip gateway itself and already-blocked IPs
    if src_ip == GATEWAY_IP or dst_ip == GATEWAY_IP:
        return
    if src_ip in blocked_ips:
        return

    # ── Attack 7: Gateway Bypass — checked first ──────────────────────────────
    if detect_gateway_bypass(src_ip):
        return

    # ── TCP ───────────────────────────────────────────────────────────────────
    if pkt.haslayer(TCP):
        tcp      = pkt[TCP]
        flags    = tcp.flags
        dst_port = tcp.dport

        # SYN packets — check flood and beacon
        if flags == "S":
            # Attack 2: SYN Flood — checked FIRST
            if detect_syn_flood(src_ip, now):
                return
            if src_ip in blocked_ips:
                return

            # Attack 3: Slow Beacon
            detect_slow_beacon(src_ip, dst_ip, dst_port, now)
            if src_ip in blocked_ips:
                return

        # Attack 1: Port Scan — checked BEFORE NAT abuse
        scan_fired = detect_port_scan(src_ip, dst_port, now)
        if src_ip in blocked_ips:
            return

        # Attack 4: Multi-device Coordination
        detect_multi_device_coord(src_ip, dst_port, now)
        if src_ip in blocked_ips:
            return

        # Attack 6: Encrypted C2 (HTTPS only)
        if dst_port == 443:
            detect_https_c2(src_ip, dst_ip, now)
            if src_ip in blocked_ips:
                return

        # Attack 5: NAT Edge Abuse — ONLY if port scan did NOT fire
        if not scan_fired:
            detect_nat_abuse(src_ip, dst_port, now)

    # ── UDP ───────────────────────────────────────────────────────────────────
    elif pkt.haslayer(UDP):
        dst_port   = pkt[UDP].dport
        scan_fired = detect_port_scan(src_ip, dst_port, now)
        if src_ip in blocked_ips:
            return
        detect_multi_device_coord(src_ip, dst_port, now)
        if src_ip in blocked_ips:
            return
        if not scan_fired:
            detect_nat_abuse(src_ip, dst_port, now)

# =============================================================================
#  FALLBACK: ss-based monitor
# =============================================================================

def ss_monitor_loop(interval=0.3):
    log.info("[SS-MONITOR] scapy unavailable — using ss fallback (limited)...")
    attempt_log = defaultdict(list)
    while True:
        try:
            result = subprocess.run(["ss", "-tnp"], capture_output=True, text=True)
            now = time.time()
            for line in result.stdout.splitlines():
                if "ESTAB" not in line:
                    continue
                parts = line.split()
                if len(parts) < 5:
                    continue
                remote = parts[4]
                src_ip = remote.rsplit(":", 1)[0]
                if src_ip.startswith("[") or src_ip == GATEWAY_IP:
                    continue
                if src_ip in blocked_ips:
                    continue
                attempt_log[src_ip].append(now)
                attempt_log[src_ip] = [t for t in attempt_log[src_ip] if now - t < 10]
                if len(attempt_log[src_ip]) >= 10:
                    push_nftables_block(src_ip, f"SS_THRESHOLD ({len(attempt_log[src_ip])} conns/10s)")
        except Exception as e:
            log.error(f"[SS] {e}")
        time.sleep(interval)

# =============================================================================
#  BACKGROUND THREADS
# =============================================================================

def status_reporter(interval=30):
    while True:
        time.sleep(interval)
        with lock:
            n   = len(blocked_ips)
            top = sorted(anomaly_score.items(), key=lambda x: -x[1])[:5]
        if n > 0:
            log.info(f"[STATUS] Total blocked={n}  IPs={blocked_ips}")
        if top:
            log.info(f"[STATUS] Top anomaly scores: {top}")


def score_decay_loop(interval=60, rate=0.85):
    while True:
        time.sleep(interval)
        with lock:
            for ip in list(anomaly_score.keys()):
                if ip not in blocked_ips:
                    anomaly_score[ip] *= rate
                    if anomaly_score[ip] < 1:
                        del anomaly_score[ip]

# =============================================================================
#  MAIN
# =============================================================================

def main():
    print("""
╔══════════════════════════════════════════════════════════════╗
║         netwatch_layer2.py — IoT Gateway L2 Defense         ║
║  PortScan | SYNFlood | Beacon | Coord | NAT | C2 | Bypass   ║
╚══════════════════════════════════════════════════════════════╝
    """)

    log.info(f"[INIT] Interface     : {INTERFACE}")
    log.info(f"[INIT] Subnet        : {INTERNAL_SUBNET}*")
    log.info(f"[INIT] Gateway IP    : {GATEWAY_IP}")
    log.info(f"[INIT] PORT_SCAN     : {PORT_SCAN_THRESHOLD} ports / {PORT_SCAN_WINDOW}s")
    log.info(f"[INIT] SYN_FLOOD     : {SYN_FLOOD_THRESHOLD} SYNs / {SYN_FLOOD_WINDOW}s")
    log.info(f"[INIT] SLOW_BEACON   : {BEACON_MIN_HITS} hits / {BEACON_WINDOW}s  regularity<{BEACON_REGULARITY}")
    log.info(f"[INIT] NAT_ABUSE     : {NAT_ABUSE_THRESHOLD} hits (last-resort only)")
    log.info(f"[INIT] ANOMALY_LIMIT : {ANOMALY_SCORE_LIMIT} pts")

    setup_nftables()
    flush_nftables()

    threading.Thread(target=status_reporter,  daemon=True).start()
    threading.Thread(target=score_decay_loop, daemon=True).start()

    if SCAPY_AVAILABLE:
        log.info(f"\n[SCAPY] Sniffing on {INTERFACE} — Press Ctrl+C to stop\n")
        try:
            sniff(
                iface=INTERFACE,
                prn=packet_handler,
                store=False,
                filter="ip",
            )
        except PermissionError:
            log.error("[!] Permission denied — run with: sudo python3 netwatch_layer2.py")
            sys.exit(1)
        except KeyboardInterrupt:
            log.info("\n[EXIT] Stopped by user.")
            log.info(f"[EXIT] Final blocked IPs ({len(blocked_ips)}): {blocked_ips}")
            print("\nFinal nftables rules:")
            print(list_blocked())
    else:
        try:
            ss_monitor_loop()
        except KeyboardInterrupt:
            log.info("[EXIT] Stopped.")


if __name__ == "__main__":
    import os
    if os.geteuid() != 0:
        print("[!] Must run as root: sudo python3 netwatch_layer2.py")
        sys.exit(1)
    main()
