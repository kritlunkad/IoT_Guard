# Roadmap - NetGuard (Layer 2)

## Phase 1 (Current) - Minimal TCP Enforcement
- [x] Static device allowlist
- [x] IP restriction enforcement
- [x] Port restriction enforcement
- [x] Per-device concurrency cap
- [x] Auto-isolation via iptables
- [x] Fail-closed (rules persist on crash)
- [x] Single config file
- [x] dry-run mode for testing
- [x] CLI (start/stop/status)

## Phase 2 - Enhanced Monitoring
- [ ] UDP enforcement
- [ ] conntrack event-based monitoring (instead of polling)
- [ ] MAC-based device identification
- [ ] Per-device rate limiting (connections/minute)
- [ ] DHCP integration for device tracking
- [ ] nftables support (alongside iptables)
- [ ] Startup check for iptables availability

## Phase 3 - Multi-Device
- [ ] Per-device policy profiles
- [ ] Cross-device correlation
- [ ] VLAN-aware enforcement
- [ ] Device groups and shared policies
- [ ] Quarantine VLAN auto-assignment

## Phase 4 - Operational
- [ ] Structured logging (JSON)
- [ ] CLI dashboard (ncurses)
- [ ] Alert notifications (syslog, webhook)
- [ ] Config hot-reload (SIGHUP)
- [ ] Prometheus metrics endpoint
- [ ] Integration with Layer 1 status reporting
