# Technical Architecture - NetGuard (Layer 2) Phase 1

## System Diagram

```
IoT Device (192.168.1.20)
        |
        | Outbound TCP
        v
+---------------------------+
|   Linux Gateway (Pi)      |
|                           |
|   +-------------------+   |
|   |    NetGuard       |   |
|   |                   |   |
|   | Monitor:          |   |
|   |  /proc/net/tcp    |   |
|   |  ss (fallback)    |   |
|   |                   |   |
|   | Enforce:          |   |
|   |  iptables chain   |   |
|   |  NETGUARD         |   |
|   +-------------------+   |
|                           |
|   iptables FORWARD chain  |
+---------------------------+
        |
        v
    Internet
```

## Single File Architecture

| Component | Location in netguard.py | Purpose |
|-----------|------------------------|---------|
| Config loader | `load_config()` | Parse YAML without external deps |
| Monitor | `parse_proc_net_tcp()`, `parse_ss_output()` | Detect connections |
| Policy checker | `check_connection()` | Validate against allowlist |
| Enforcer | `setup_chain()`, `isolate_device()` | Manage iptables rules |
| Daemon loop | `daemon_loop()` | Poll, check, enforce |
| CLI | `main()` | start/stop/status |

## Enforcement Flow

```
1. STARTUP
   setup_chain() installs fail-closed baseline:
     For each device:
       ACCEPT -> allowed (IP, port) pairs
       DROP   -> everything else

2. RUNNING
   Every poll_interval:
     Parse /proc/net/tcp or ss
     For each monitored device:
       Count active connections
       If count > cap -> isolate_device()
       For each connection:
         If dest_ip not in allowed -> isolate_device()
         If dest_port not in allowed -> isolate_device()

3. VIOLATION
   isolate_device() inserts DROP at position 1:
     iptables -I NETGUARD 1 -s <device_ip> -j DROP
   This overrides all ACCEPT rules for that device.

4. CRASH (fail-closed)
   iptables rules persist in kernel.
   DROP rules remain active without daemon.
   Device stays restricted.

5. CLEAN STOP
   teardown_chain() removes NETGUARD chain.
   Only via explicit './netguard.py stop'.
```

## iptables Chain Structure

```
FORWARD chain:
  -> NETGUARD chain (jump)

NETGUARD chain:
  [1] ACCEPT -s 192.168.1.20 -d 192.168.1.100 -p tcp --dport 8883
  [2] ACCEPT -s 192.168.1.20 -d 93.184.216.34 -p tcp --dport 443
  [3] ACCEPT -s 192.168.1.20 -d 216.239.35.4 -p tcp --dport 123
  [4] DROP   -s 192.168.1.20 -p tcp    <- catch-all (fail-closed)
  ...repeat for each device...
```

On isolation, a new rule is inserted at position 1:
```
  [1] DROP   -s 192.168.1.20             <- overrides everything
  [2] ACCEPT -s 192.168.1.20 -d ...      <- never reached
  ...
```

## Config Format

```yaml
allowed_devices:
  - 192.168.1.20
allowed_outbound_ips:
  - 192.168.1.100
allowed_ports:
  - 443
  - 8883
max_concurrent_connections: 5
poll_interval_seconds: 2
```

No external YAML library needed - custom parser handles this format.
