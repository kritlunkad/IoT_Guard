# Technical Architecture - IoTGuard Phase 1

## System Diagram

```
Application (compromised)
        |
        | connect(ip, port)
        v
+------------------+
|    IoTGuard       |
|                   |
|  iotguard_init()  |  -> validate manifest
|  iotguard_start() |  -> activate enforcement
|  iotguard_check() |  -> concurrency + policy
|                   |
+------------------+
        |
        | ALLOW / DENY
        v
   TCP/IP Stack
```

## Files

| File | Purpose | Lines |
|------|---------|-------|
| `iotguard/iotguard.h` | Public API (init, start, check) | ~70 |
| `iotguard/iotguard.c` | Engine: state machine, concurrency, fail-closed | ~120 |
| `iotguard/policy.h` | Manifest struct, check function declaration | ~40 |
| `iotguard/policy.c` | Static allowlist, deny-by-default lookup | ~45 |

## Engine State Machine

```
 [RESET] --init()--> [INITIALIZED] --start()--> [ACTIVE]
    |                      |                        |
    |                      |                  (any error)
    |                      |                        |
    +------- DENY ---------+-------- DENY --------->[FAILED]
                                                      |
                                                   DENY-all
                                                  (permanent)
```

## Check Pipeline

```
iotguard_check_tcp(ip, port):
  1. s_started?    No -> DENY
  2. s_failed?     Yes -> DENY
  3. active >= 8?  Yes -> DENY (concurrency cap)
  4. policy_check? No -> DENY (not in allowlist)
  5. -> ALLOW (increment active count)
```

## Policy Manifest

```c
typedef struct {
    uint32_t ip;            // Network byte order
    uint32_t subnet_mask;   // 0xFFFFFFFF = exact match
    uint16_t port_min;      // Inclusive
    uint16_t port_max;      // Inclusive
} IotguardRule;
```

- Max 16 rules (configurable via `IOTGUARD_MAX_RULES`)
- Stored as `const` -> `.rodata` on ESP32 (flash-backed, read-only)
- Linear scan: O(n) where n <= 16

## Memory Usage

| Component | Bytes |
|-----------|-------|
| Manifest (16 rules x 12 bytes) | 196 |
| Engine state (4 variables) | 12 |
| **Total** | **~208 bytes** |

Target: < 5 KB. Actual: 208 bytes (4% of budget).
