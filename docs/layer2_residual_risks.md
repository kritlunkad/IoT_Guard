# Residual Risks - NetGuard Phase 1

## R1: IP Spoofing
**Risk**: Device could spoof its source IP to bypass device allowlist.
**Bound**: iptables rules match on source IP. Spoofed traffic may bypass monitoring.
**Mitigation**: Phase 2: ARP-based device identification, MAC binding.

## R2: UDP Bypass
**Risk**: Only TCP connections are monitored. UDP exfiltration is unrestricted.
**Mitigation**: Phase 2: UDP monitoring and enforcement.

## R3: Within-Policy Exfiltration
**Risk**: Data can be exfiltrated to allowed endpoints on allowed ports.
**Bound**: By design. Network layer cannot inspect TLS payloads.
**Mitigation**: Server-side anomaly detection.

## R4: Gateway Compromise
**Risk**: If attacker gains access to the Pi, they can remove iptables rules.
**Bound**: Gateway is trusted boundary. Physical security assumed.
**Mitigation**: Harden gateway OS, disable SSH from IoT VLAN.

## R5: Polling Gap
**Risk**: Short-lived connections may complete between poll intervals.
**Bound**: Fail-closed baseline DROP rules block unauthorized (IP, port) pairs regardless of polling. Only rate-abuse (within-policy rapid connections) may slip between polls.
**Mitigation**: Phase 2: conntrack event-based monitoring instead of polling.

## R6: YAML Config Tampering
**Risk**: If attacker modifies config.yaml, policy is weakened.
**Bound**: Config is on the gateway, not the IoT device.
**Mitigation**: File permissions (root-only), integrity monitoring.

## Summary

| Risk | Severity | Phase 1 Bounded? | Fix In |
|------|----------|------------------|--------|
| R1: IP spoofing | Medium | No | Phase 2 (MAC binding) |
| R2: UDP bypass | High | No | Phase 2 |
| R3: Within-policy exfil | Medium | Yes (by design) | Server-side |
| R4: Gateway compromise | Critical | Yes (trust boundary) | OS hardening |
| R5: Polling gap | Low | Partial (baseline DROP) | Phase 2 (conntrack) |
| R6: Config tampering | Medium | Yes (file perms) | Integrity check |
