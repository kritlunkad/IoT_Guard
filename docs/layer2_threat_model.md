# Threat Model - NetGuard (Layer 2) Phase 1

## Attacker Profile
- **Capability**: Compromised IoT firmware with network access
- **Access**: Device on local network, can initiate TCP connections
- **Goal**: Unauthorized outbound connections from IoT device
- **Constraint**: Cannot access the gateway device (Pi) directly

## Trust Boundaries

```
UNTRUSTED: IoT device firmware (compromised)
--------------------------------------------
ENFORCEMENT: NetGuard on Linux gateway
--------------------------------------------
TRUSTED: Gateway OS, iptables kernel module
```

## Threats Addressed

| Threat | Attack | Defense |
|--------|--------|---------|
| C2 communication | Device connects to undeclared IP | iptables DROP + auto-isolation |
| Data exfiltration | Device connects on undeclared port | Port check + isolation |
| Connection flood | Device opens many connections | Concurrency cap + isolation |
| Bypass Layer 1 | Firmware replaced without IoTGuard | Layer 2 enforces independently |
| Disable enforcement | Kill netguard daemon | Fail-closed: iptables rules persist |

## Threats NOT Addressed (Phase 1)

| Threat | Why Deferred |
|--------|-------------|
| UDP exfiltration | Only TCP monitored (Phase 2) |
| Traffic within policy | No payload inspection (by design) |
| MAC spoofing | IP-based device identification only (Phase 2) |
| Gateway compromise | Gateway is trusted boundary |
| Cross-device attacks | Single-device monitoring (Phase 2) |
| Encrypted payload analysis | No TLS inspection (by design) |

## Assumptions
1. Gateway device (Pi) is physically secure
2. Gateway acts as network router/bridge for IoT devices
3. iptables kernel module is functional
4. Attacker cannot SSH/access the gateway
