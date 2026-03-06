# Integration Guide - NetGuard (Layer 2)

## Prerequisites

| Requirement | Details |
|-------------|---------|
| OS | Linux (Debian/Ubuntu, Raspberry Pi OS) |
| Python | 3.6+ (no external packages needed) |
| iptables | Standard Linux kernel module |
| Network | Gateway must route IoT device traffic |
| Permissions | Root (for iptables management) |

## Setup

### 1. Network Configuration

The gateway (Pi) must be the default route for IoT devices, either via:
- DHCP gateway assignment
- Static route on IoT device
- VLAN routing

```
IoT Device (192.168.1.20)
    |
    | default gw = 192.168.1.1 (Pi)
    v
Raspberry Pi (192.168.1.1)
    |
    | NAT / bridge
    v
Internet
```

Enable IP forwarding:
```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
# Persist: add net.ipv4.ip_forward=1 to /etc/sysctl.conf
```

### 2. Install NetGuard

```bash
# Copy files
cp -r netguard/ /opt/netguard/
chmod +x /opt/netguard/netguard.py
```

### 3. Configure Policy

Edit `/opt/netguard/config.yaml`:

```yaml
allowed_devices:
  - 192.168.1.20      # Your IoT device IP

allowed_outbound_ips:
  - 192.168.1.100     # MQTT broker
  - 93.184.216.34     # API server

allowed_ports:
  - 443               # HTTPS
  - 8883              # MQTTS

max_concurrent_connections: 5
poll_interval_seconds: 2
```

### 4. Start

```bash
sudo python3 /opt/netguard/netguard.py start --config /opt/netguard/config.yaml
```

### 5. Verify

```bash
# Check iptables rules
sudo iptables -L NETGUARD -n --line-numbers

# Check status
sudo python3 /opt/netguard/netguard.py status
```

### 6. Stop (removes iptables rules)

```bash
sudo python3 /opt/netguard/netguard.py stop
```

## Running as systemd Service

Create `/etc/systemd/system/netguard.service`:

```ini
[Unit]
Description=NetGuard Layer 2 Enforcement
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/netguard/netguard.py start --config /opt/netguard/config.yaml
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable netguard
sudo systemctl start netguard
```

## Testing (Dry-Run)

Test without real iptables changes:
```bash
python3 netguard.py start --config config.yaml --dry-run
```

Run test suite:
```bash
python3 tests/test_netguard.py
```
