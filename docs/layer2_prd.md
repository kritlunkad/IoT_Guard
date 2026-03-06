# PRD - NetGuard (Layer 2) Phase 1

## Overview
NetGuard is a deterministic network-level egress enforcement daemon for Linux gateway devices (Raspberry Pi class). It monitors outbound TCP from IoT devices on the local network and enforces static IP/port restrictions via iptables.

## Problem
Even with Layer 1 firmware enforcement, a defense-in-depth strategy requires network-level containment. If firmware enforcement is bypassed (e.g., firmware replaced entirely), the network layer must independently restrict outbound access.

## Phase 1 Scope

### In Scope
| Feature | Description |
|---------|-------------|
| Static device allowlist | Monitor specific device IPs |
| IP restriction | Only declared destination IPs allowed |
| Port restriction | Only declared ports allowed |
| Concurrency cap | Per-device connection limit |
| Auto-isolation | iptables DROP on violation |
| Fail-closed | Rules persist if daemon crashes |
| Single config file | YAML-like, no dynamic learning |

### Out of Scope (Phase 2+)
- ML anomaly detection
- Traffic baselining
- Payload/TLS inspection
- Cross-device correlation
- Cloud integration
- Dashboard UI
- UDP enforcement
- Rate limiting

## Success Criteria
1. IP + port enforcement works
2. Concurrency cap triggers auto-isolation
3. Fail-closed verified (kill daemon, rules persist)
4. Demo works on Linux/WSL
