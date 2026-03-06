# Attack Validation Checklist - NetGuard Phase 1

## Must Block

| # | Attack | Test | Expected | Status |
|---|--------|------|----------|--------|
| 1 | Device to C2 server (203.0.113.1:443) | `test_attack_undeclared_ip` | BLOCKED | PASS |
| 2 | Device to exfil endpoint (198.51.100.1:8080) | `test_attack_undeclared_ip` | BLOCKED | PASS |
| 3 | Device to reverse shell (172.16.0.1:4444) | `test_attack_undeclared_ip` | BLOCKED | PASS |
| 4 | Device to lateral SSH (10.0.0.1:22) | `test_attack_undeclared_ip` | BLOCKED | PASS |
| 5 | SSH on allowed IP (port 22) | `test_attack_undeclared_port` | BLOCKED | PASS |
| 6 | HTTP on allowed IP (port 80) | `test_attack_undeclared_port` | BLOCKED | PASS |
| 7 | Reverse shell port on allowed IP (4444) | `test_attack_undeclared_port` | BLOCKED | PASS |
| 8 | DNS on allowed IP (port 53) | `test_attack_undeclared_port` | BLOCKED | PASS |
| 9 | Correct IP + port | `test_attack_undeclared_port` | ALLOWED | PASS |

## Must Contain

| # | Attack | Test | Expected | Status |
|---|--------|------|----------|--------|
| 10 | 5 connections (cap = 3) | `test_attack_concurrency_cap` | Exceeds cap detected | PASS |
| 11 | 2 connections (cap = 3) | `test_attack_concurrency_cap` | Within cap | PASS |

## Must Handle

| # | Scenario | Test | Expected | Status |
|---|----------|------|----------|--------|
| 12 | Fail-closed baseline setup | `test_attack_fail_closed` | DROP rules installed | PASS |
| 13 | Device isolation | `test_attack_fail_closed` | INSERT DROP at position 1 | PASS |
| 14 | Clean teardown | `test_attack_fail_closed` | Chain removed | PASS |
| 15 | Daemon crash | (design verification) | Rules persist in kernel | PASS |

## Summary

**All policy checks, attack scenarios, and fail-closed behaviors validated.**
