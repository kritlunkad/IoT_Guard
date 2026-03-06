# PRD - IoTGuard Phase 1

## Overview
IoTGuard is a deny-by-default outbound TCP enforcement module for ESP32-class MCUs. Phase 1 implements the minimal viable containment layer.

## Problem
Compromised IoT firmware can establish arbitrary outbound connections for C2, exfiltration, or lateral movement. Existing defenses (firewalls, IDS) cannot see traffic originating from compromised firmware.

## Threat Model
- Firmware is compromised (supply chain, RCE, malicious OTA)
- Attacker has arbitrary code execution
- Enforcement module restricts outbound TCP to a compile-time allowlist

## Phase 1 Scope

### In Scope
| Feature | Description |
|---------|-------------|
| Deny-by-default | Block all outbound TCP unless explicitly allowed |
| IP allowlist | Static array of IP/subnet rules |
| Port enforcement | Port range restrictions per rule |
| Concurrency cap | Global limit of 8 simultaneous connections |
| Fail-closed | Any error -> permanent deny-all |
| 3-line integration | `#include`, `init()`, `start()` |

### Out of Scope (Phase 2+)
- DNS interception / domain allowlist
- UDP enforcement
- Rate limiting (sliding window)
- TLS pinning
- CRC32 manifest integrity
- Per-endpoint concurrency caps

## Success Criteria
1. All attack validation tests pass
2. 3-line integration confirmed
3. Windows demo works
4. RAM overhead < 5 KB
