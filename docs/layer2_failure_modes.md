# Failure Mode Analysis - NetGuard Phase 1

## F1: Daemon Crash

| Aspect | Detail |
|--------|--------|
| Trigger | Unhandled exception, OOM, kill signal |
| Effect | Daemon loop stops polling |
| iptables state | **Rules persist** (kernel-level) |
| Device traffic | Blocked by fail-closed DROP rules |
| Recovery | systemd auto-restart or manual `./netguard.py start` |
| Severity | LOW - fail-closed by design |

## F2: Config File Missing

| Aspect | Detail |
|--------|--------|
| Trigger | config.yaml deleted or path wrong |
| Effect | `load_config()` returns defaults (empty lists) |
| Validation | `validate_config()` rejects empty lists |
| Result | Daemon refuses to start, exits with error |
| Severity | LOW - no enforcement = no false ALLOW |

## F3: Config File Malformed

| Aspect | Detail |
|--------|--------|
| Trigger | Syntax error, wrong types |
| Effect | Parser skips malformed lines |
| Validation | If critical fields empty, daemon refuses to start |
| Severity | LOW - parser is permissive but validator is strict |

## F4: iptables Unavailable

| Aspect | Detail |
|--------|--------|
| Trigger | iptables not installed, kernel module missing |
| Effect | `iptables_run()` returns False, rules not installed |
| Result | Daemon runs but has no real enforcement |
| Severity | HIGH - no enforcement at all |
| Mitigation | Check iptables availability at startup (Phase 2) |

## F5: /proc/net/tcp Unavailable

| Aspect | Detail |
|--------|--------|
| Trigger | Non-Linux OS, containerized environment |
| Effect | `parse_proc_net_tcp()` returns empty list |
| Fallback | `parse_ss_output()` via ss command |
| If both fail | No connections detected, no violations triggered |
| Severity | MEDIUM - baseline DROP rules still enforce |

## F6: Device IP Changes

| Aspect | Detail |
|--------|--------|
| Trigger | DHCP lease renewal gives device new IP |
| Effect | New IP not in `allowed_devices`, not monitored |
| Result | No enforcement on new IP (but no ACCEPT rules either) |
| Severity | MEDIUM - device escapes monitoring |
| Mitigation | Use static IPs or DHCP reservation |

## Summary

| Failure | Fail-Closed? | Severity |
|---------|-------------|----------|
| Daemon crash | YES | Low |
| Config missing | YES (won't start) | Low |
| Config malformed | YES (validator catches) | Low |
| iptables missing | NO | High |
| /proc unavailable | PARTIAL (baseline rules) | Medium |
| Device IP change | NO | Medium |
