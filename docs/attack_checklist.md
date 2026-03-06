# Attack Validation Checklist - Phase 1

## Must Block

| # | Attack | Test | Expected | Status |
|---|--------|------|----------|--------|
| 1 | Connect to undeclared IP (C2 server) | `test_attack_undeclared_ip` | DENY | PASS |
| 2 | Connect to undeclared IP (random) | `test_attack_undeclared_ip` | DENY | PASS |
| 3 | Connect to undeclared IP (internal) | `test_attack_undeclared_ip` | DENY | PASS |
| 4 | SSH on allowed IP (wrong port) | `test_attack_undeclared_port` | DENY | PASS |
| 5 | HTTP on allowed IP (wrong port) | `test_attack_undeclared_port` | DENY | PASS |
| 6 | Reverse shell port on allowed IP | `test_attack_undeclared_port` | DENY | PASS |
| 7 | Correct IP+port passes | `test_attack_undeclared_port` | ALLOW | PASS |

## Must Contain

| # | Attack | Test | Expected | Status |
|---|--------|------|----------|--------|
| 8 | Concurrency flood (20 attempts) | `test_attack_concurrency_flood` | Max 8 allowed | PASS |
| 9 | Connection release and recovery | `test_attack_concurrency_flood` | Slots freed | PASS |

## Must Fail-Closed

| # | Scenario | Test | Expected | Status |
|---|----------|------|----------|--------|
| 10 | Check before init | `test_attack_fail_closed` | DENY | PASS |
| 11 | Check after init, before start | `test_attack_fail_closed` | DENY | PASS |
| 12 | Check after start | `test_attack_fail_closed` | ALLOW | PASS |

## Summary

**21 assertions, 21 passed, 0 failed.**
