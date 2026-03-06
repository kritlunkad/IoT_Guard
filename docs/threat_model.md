# Threat Model - IoTGuard Phase 1

## Attacker Profile
- **Capability**: Arbitrary code execution on the MCU
- **Access**: Full firmware-level (compromised via supply chain, OTA, or RCE)
- **Goal**: Establish unauthorized outbound TCP connections
- **Constraint**: Cannot physically modify hardware (remote attacker)

## Trust Boundary

```
UNTRUSTED: Application firmware (compromised)
-------------------------------------------------
ENFORCEMENT: IoTGuard (this module)
-------------------------------------------------
TRUSTED: Hardware TCP/IP stack, network interface
```

## Threats Addressed (Phase 1)

| Threat | Attack | Defense |
|--------|--------|---------|
| Unauthorized C2 | Connect to undeclared IP | IP allowlist blocks |
| Data exfiltration | Connect on undeclared port | Port enforcement blocks |
| Connection flood | Open 100+ connections | Concurrency cap (8) bounds |
| Disable enforcement | Remove/bypass module | Fail-closed: uninitialized = DENY |
| Crash enforcement | Trigger error state | Fail-closed: error = permanent DENY |

## Threats NOT Addressed (Phase 1)

| Threat | Why Deferred |
|--------|-------------|
| DNS-based bypass | No DNS interception yet (Phase 2) |
| UDP exfiltration | Only TCP enforced (Phase 2) |
| Rate-based abuse | No sliding window yet (Phase 2) |
| Manifest tampering | No CRC integrity yet (Phase 2) |
| Within-policy exfil | Module doesn't inspect payloads (by design) |
| Physical/JTAG bypass | Software-only defense (needs secure boot) |

## Assumptions
1. The enforcement module binary is loaded before any networking
2. `iotguard_init()` and `iotguard_start()` are called before `connect()`
3. On ESP32, the TCP hook intercepts all outbound connections
4. The policy manifest is compiled by a trusted build pipeline
