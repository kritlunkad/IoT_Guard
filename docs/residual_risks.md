# Residual Risks - IoTGuard Phase 1

## R1: Data Exfiltration via Allowed Endpoints

**Risk**: Attacker can exfiltrate data to any allowed endpoint using allowed ports.

**Bound**: Concurrency cap (8 connections) limits parallel exfil channels. No payload inspection (by design).

**Mitigation**: Server-side anomaly detection on receiving endpoints.

## R2: DNS Bypass (Phase 1 Gap)

**Risk**: Attacker can resolve an allowed domain to a malicious IP and connect using the raw IP.

**Bound**: Only IP-based rules exist in Phase 1. Domain-based rules with DNS interception are Phase 2.

**Mitigation**: Phase 2: DNS interception, domain allowlist, IP stickiness.

## R3: UDP Bypass (Phase 1 Gap)

**Risk**: Attacker can send UDP traffic to any destination. Only TCP is enforced in Phase 1.

**Mitigation**: Phase 2: UDP enforcement via `iotguard_check_udp()`.

## R4: Manifest Tampering

**Risk**: Attacker with memory write access could modify the policy manifest in RAM.

**Bound**: Manifest is `const` (`.rodata` = flash-backed on ESP32). Writing to flash triggers hardware fault.

**Mitigation**: Phase 2: CRC32 integrity verification on every check.

## R5: State Variable Corruption

**Risk**: Attacker could corrupt `s_started` or `s_failed` via buffer overflow.

**Bound**: `s_failed=false` is the only dangerous corruption (re-enables traffic). `s_started=false` or `s_initialized=false` would trigger deny-all.

**Mitigation**: MPU protection for critical variables (hardware-level, outside module scope).

## Summary

| Risk | Severity | Phase 1 Bounded? | Fix In |
|------|----------|------------------|--------|
| R1: Allowed exfil | Medium | Yes (concurrency cap) | By design |
| R2: DNS bypass | High | No | Phase 2 |
| R3: UDP bypass | High | No | Phase 2 |
| R4: Manifest tamper | Medium | Partial (const/flash) | Phase 2 |
| R5: State corruption | High | Partial (fail-closed) | Hardware MPU |
