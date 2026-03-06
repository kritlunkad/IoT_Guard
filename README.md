# IoTGuard

Deny-by-default outbound TCP enforcement for ESP32-class devices.

## What It Does

Blocks all outbound TCP connections unless explicitly allowed by a compile-time policy. If anything goes wrong, it fails closed (denies everything).

## Integration

```c
#include "iotguard.h"

iotguard_init();
iotguard_start();
```

That's it. All outbound TCP is now enforced.

## Policy

Edit `iotguard/policy.c` to define your allowlist:

```c
const IotguardManifest g_iotguard_manifest = {
    .rule_count = 2,
    .rules = {
        { .ip = IP4(192,168,1,100), .subnet_mask = 0xFFFFFFFF,
          .port_min = 8883, .port_max = 8883 },
        { .ip = IP4(93,184,216,34), .subnet_mask = 0xFFFFFFFF,
          .port_min = 443,  .port_max = 443 },
    }
};
```

## Project Structure

```
iotguard/
  iotguard.h      Public API
  iotguard.c      Engine (120 lines)
  policy.h        Manifest struct
  policy.c        Your allowlist
tests/
  test_main.c     Attack validation
demo/
  windows_sim.c   Windows simulator
docs/
  prd.md          Requirements
  architecture.md Technical design
  threat_model.md Threat analysis
  attack_checklist.md Validation results
  residual_risks.md  Known limitations
  roadmap.md      Future phases
```

## Build & Run (Windows)

Requires GCC (e.g. MSYS2 ucrt64):

```bash
# Tests
gcc -std=c11 -Wall -Wextra -Werror -Wpedantic -DIOTGUARD_SILENT \
    -Iiotguard -o tests.exe \
    tests/test_main.c iotguard/iotguard.c iotguard/policy.c
./tests.exe

# Demo
gcc -std=c11 -Wall -Wextra -Werror -Wpedantic \
    -Iiotguard -o demo.exe \
    demo/windows_sim.c iotguard/iotguard.c iotguard/policy.c
./demo.exe
```

## Phase 1 Features

| Feature | Status |
|---------|--------|
| Deny-by-default TCP | Done |
| IP allowlist (subnet support) | Done |
| Port enforcement | Done |
| Concurrency cap (8) | Done |
| Fail-closed | Done |
| 3-line integration | Done |

## Phase 2 (Planned)

DNS interception, UDP enforcement, rate limiting, CRC32 integrity, per-endpoint caps.

---

# NetGuard (Layer 2) - Network Enforcement

Network-level egress containment daemon for Linux gateways.

## What It Does

Monitors outbound TCP from IoT devices, enforces static IP/port policy via iptables, auto-isolates violators. Fails closed if daemon crashes.

## Quick Start

```bash
# Configure
vi netguard/config.yaml

# Start (requires sudo for iptables)
sudo python3 netguard/netguard.py start --config netguard/config.yaml

# Or dry-run (no real iptables)
python3 netguard/netguard.py start --dry-run

# Tests
python3 tests/test_netguard.py
```

## Layer 2 Features

| Feature | Status |
|---------|--------|
| Device monitoring (IP-based) | Done |
| IP restriction enforcement | Done |
| Port restriction enforcement | Done |
| Per-device concurrency cap | Done |
| Auto-isolation via iptables | Done |
| Fail-closed (rules persist) | Done |
| Single config file | Done |
| Dry-run mode | Done |

---

## License

Proprietary.
