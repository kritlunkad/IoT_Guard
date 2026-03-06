# IoTGuard - Layer 1 Egress Enforcement Module
## Complete Technical Overview

---

# 1. The Problem

## IoT Devices Are Vulnerable

- ESP32-class microcontrollers run firmware with full network access
- Firmware can be compromised via:
  - **Supply chain attacks** (malicious code injected during manufacturing)
  - **Over-the-air (OTA) updates** (attacker pushes rogue firmware)
  - **Remote code execution (RCE)** (exploited vulnerability)
- Once compromised, the attacker has **arbitrary code execution** on the device

## What Compromised Firmware Can Do

| Action | Purpose |
|--------|---------|
| Connect to C2 server | Receive attacker commands |
| Exfiltrate sensor data | Steal user/environmental data |
| Open reverse shell | Give attacker interactive access |
| Lateral movement (SSH) | Pivot to other devices on network |
| DNS tunneling | Covert data exfiltration channel |

## Why Existing Defenses Fail

| Defense | Why It Fails |
|---------|-------------|
| Network firewall | Can't distinguish legitimate vs malicious firmware traffic |
| Host-based IDS | Requires resources unavailable on constrained MCUs |
| Anomaly detection | Needs ML models, training data, compute power |
| Signature scanning | Attacker can easily modify payloads |

**Key insight**: All existing defenses assume trusted firmware. Once firmware is compromised, they are blind.

---

# 2. The Solution: IoTGuard

## One-Line Summary

**A compile-time allowlist that blocks all outbound TCP connections not explicitly permitted, enforced at the firmware level.**

## Core Philosophy

| Principle | Meaning |
|-----------|---------|
| **Deny by default** | Nothing goes out unless explicitly declared |
| **Fail closed** | Any error = all connections permanently blocked |
| **Deterministic** | No ML, no heuristics, no signatures - just rules |
| **Minimal** | ~275 lines of C, ~208 bytes RAM |
| **3-line integration** | Drop into any ESP32 project with 3 lines of code |

## What It Is vs What It Is NOT

| It IS | It is NOT |
|-------|-----------|
| A deterministic containment layer | An anomaly detector |
| A compile-time allowlist enforcer | A signature engine |
| A fail-closed safety mechanism | A deep packet inspector |
| A firmware-level network gate | An AI/ML security system |

---

# 3. How It Works

## Integration (Developer's View)

```c
#include "iotguard.h"

void app_main(void) {
    iotguard_init();    // Validate policy, set up state
    iotguard_start();   // Activate enforcement

    // All outbound TCP is now enforced automatically.
    // No other changes needed in your code.
}
```

## Architecture Diagram

```
+------------------------------------------+
|     Application Firmware (UNTRUSTED)     |
|     (potentially compromised code)       |
+------------------+-----------------------+
                   |
                   | connect(ip, port)
                   v
+------------------------------------------+
|            IoTGuard Engine               |
|                                          |
|  +----------+  +----------+  +--------+ |
|  |  State   |  | Policy   |  | Conc.  | |
|  | Machine  |  | Check    |  |  Cap   | |
|  +----------+  +----------+  +--------+ |
|                                          |
|         ALLOW  or  DENY                  |
+------------------+-----------------------+
                   |
                   v
+------------------------------------------+
|         TCP/IP Stack (lwIP)              |
|         Network Interface                |
+------------------------------------------+
```

## Engine State Machine

```
                  iotguard_init()
 [NOT READY] ----------------------> [INITIALIZED]
     |                                      |
     |                               iotguard_start()
     |                                      |
     |                                      v
     |                                 [ACTIVE]
     |                                      |
     |                                (any error)
     |                                      |
     v                                      v
  DENY ALL  <------------------------  [FAILED]
  (default)                          DENY ALL
                                    (permanent,
                                     no recovery)
```

**Key**: The system starts in DENY ALL. It only allows traffic after both `init()` and `start()` succeed. Any failure at any point triggers permanent DENY ALL.

## Decision Pipeline (Per Connection)

```
iotguard_check_tcp(dest_ip, dest_port)
    |
    v
[1] Engine started?  --NO--> DENY
    |YES
    v
[2] Engine failed?   --YES-> DENY
    |NO
    v
[3] Active conns >= 8? --YES-> DENY  (concurrency cap)
    |NO
    v
[4] policy_check(ip, port)
    |
    +--NO MATCH--> DENY  (deny by default)
    |
    +--MATCH-----> ALLOW (increment active count)
```

**Every check is O(1) or O(n) where n = number of rules (max 16). No allocation, no syscalls, no blocking.**

---

# 4. Policy System

## How Rules Work

Each rule defines one allowed destination:

```c
typedef struct {
    uint32_t ip;            // Target IP address
    uint32_t subnet_mask;   // Subnet mask (0xFFFFFFFF = exact IP)
    uint16_t port_min;      // Allowed port range start
    uint16_t port_max;      // Allowed port range end
} IotguardRule;
```

## Example Policy

```c
const IotguardManifest g_iotguard_manifest = {
    .rule_count = 3,
    .rules = {
        // Rule 0: MQTT broker - exact IP, single port
        { .ip = IP4(192,168,1,100), .subnet_mask = 0xFFFFFFFF,
          .port_min = 8883, .port_max = 8883 },

        // Rule 1: NTP server - /24 subnet, single port
        { .ip = IP4(216,239,35,0),  .subnet_mask = 0x00FFFFFF,
          .port_min = 123,  .port_max = 123 },

        // Rule 2: API server - exact IP, single port
        { .ip = IP4(93,184,216,34), .subnet_mask = 0xFFFFFFFF,
          .port_min = 443,  .port_max = 443 },
    }
};
```

## Policy Storage

| Property | Value |
|----------|-------|
| Storage | `const` qualifier = `.rodata` section |
| On ESP32 | Flash-backed, hardware read-only |
| Max rules | 16 (configurable at compile time) |
| Runtime modifiable? | **No** - compiled into firmware binary |
| Lookup | Linear scan, O(n), n <= 16 |

---

# 5. Security Mechanisms

## 5.1 Deny-by-Default

- At startup, **no connections are allowed** (engine not started)
- After init+start, only connections matching a rule are allowed
- Any IP, port, or subnet not in the manifest = **DENIED**

## 5.2 Fail-Closed Behavior

| Scenario | Result |
|----------|--------|
| Engine not initialized | DENY all |
| Engine initialized but not started | DENY all |
| Policy manifest invalid (0 rules) | DENY all (permanent) |
| Policy manifest too large (>16 rules) | DENY all (permanent) |
| Engine enters failed state | DENY all (permanent, no recovery) |

**The `s_failed` flag is a one-way latch.** Once set, it cannot be cleared. The only fix is a device reboot + re-init.

## 5.3 Concurrency Cap

| Parameter | Value |
|-----------|-------|
| Max simultaneous TCP connections | 8 |
| Per connection | Tracked via counter |
| On close | Counter decremented |
| On overflow | Connection DENIED |

This prevents:
- Connection flooding attacks
- Resource exhaustion
- Parallel exfiltration channels (bounded to 8)

---

# 6. Attack Scenarios and Results

## Must Block (Unauthorized Access)

| Attack | What Happens | Result |
|--------|-------------|--------|
| Connect to C2 server (203.0.113.1:443) | IP not in allowlist | **BLOCKED** |
| Connect to random IP (198.51.100.1:8080) | IP not in allowlist | **BLOCKED** |
| Connect to internal IP (172.16.0.1:9999) | IP not in allowlist | **BLOCKED** |
| SSH on allowed IP (192.168.1.100:22) | Port 22 not allowed (only 8883) | **BLOCKED** |
| HTTP on allowed IP (192.168.1.100:80) | Port 80 not allowed | **BLOCKED** |
| Reverse shell (192.168.1.100:4444) | Port 4444 not allowed | **BLOCKED** |

## Must Contain (Bounded Damage)

| Attack | Limit | Result |
|--------|-------|--------|
| Open 20 connections to allowed IP | Cap = 8 | **8 allowed, 12 blocked** |
| Parallel exfiltration channels | Cap = 8 | **Max 8 channels** |

## Must Fail-Closed

| Scenario | Result |
|----------|--------|
| Check TCP before init() | **DENIED** |
| Check TCP after init() but before start() | **DENIED** |
| Check TCP after start() | **ALLOWED** (for valid endpoints) |

---

# 7. Demo Walkthrough

## Build & Run (Windows, no hardware needed)

```bash
gcc -Iiotguard -o demo.exe demo/windows_sim.c iotguard/iotguard.c iotguard/policy.c
./demo.exe
```

## Demo Output (4 Scenarios)

### Scenario 1: No Enforcement (Baseline)
Shows that without IoTGuard, a compromised device connects to **everything** - C2, exfil, reverse shell, SSH. All succeed.

### Scenario 2: IoTGuard Active
Same attack attempts after `iotguard_init()` + `iotguard_start()`:
- Legitimate traffic (MQTT, NTP, API) -> **ALLOWED**
- Attack traffic (C2, exfil, reverse shell, SSH, wrong port) -> **BLOCKED**

### Scenario 3: Concurrency Flood
12 rapid connections to an allowed endpoint:
- First 8 -> **ALLOWED**
- Remaining 4 -> **BLOCKED** (cap enforced)

### Scenario 4: Fail-Closed
Demonstrates that the engine denies everything when not properly initialized.

---

# 8. Resource Footprint

## Memory

| Component | Bytes |
|-----------|-------|
| Policy manifest (16 rules x 12 bytes + count) | 196 |
| Engine state (4 variables) | 12 |
| **Total RAM** | **~208 bytes** |
| **Budget** | **< 5,120 bytes (5 KB)** |
| **Usage** | **4% of budget** |

## Performance

| Metric | Value |
|--------|-------|
| Per-check latency | < 1 microsecond |
| Target | < 2 milliseconds |
| Check complexity | O(n), n <= 16 rules |
| Dynamic allocation | **Zero** |

## Code Size

| Component | Lines of C |
|-----------|-----------|
| iotguard.h (API) | ~70 |
| iotguard.c (engine) | ~120 |
| policy.h (structs) | ~40 |
| policy.c (allowlist) | ~45 |
| **Total library** | **~275 lines** |

---

# 9. Project Structure

```
zenith/
  iotguard/                 # The library (4 files)
    iotguard.h              #   Public API
    iotguard.c              #   Engine logic
    policy.h                #   Rule/manifest types
    policy.c                #   Compiled allowlist
  tests/                    # Test suite
    test_main.c             #   21 assertions, 6 groups
  demo/                     # Windows simulator
    windows_sim.c           #   4-scenario demo
  docs/                     # Documentation
    prd.md                  #   Product requirements
    architecture.md         #   Technical design
    threat_model.md         #   Threat analysis
    attack_checklist.md     #   Test results
    residual_risks.md       #   Known limitations
    roadmap.md              #   Future phases
  CMakeLists.txt            # Build configuration
  README.md                 # Quick start guide
```

---

# 10. Threat Model Summary

## Attacker Profile

| Attribute | Value |
|-----------|-------|
| Capability | Arbitrary code execution on MCU |
| Access | Full firmware-level |
| Entry | Supply chain, OTA, or RCE |
| Goal | Unauthorized outbound connections |
| Constraint | Remote only (no physical access) |

## Trust Boundaries

```
+-----------------------------------------+
|  UNTRUSTED: Application firmware        |
|  (assumed fully compromised)            |
+-----------------------------------------+
|  ENFORCEMENT: IoTGuard engine           |
|  (compile-time policy, fail-closed)     |
+-----------------------------------------+
|  TRUSTED: Hardware, TCP/IP stack        |
+-----------------------------------------+
```

## What Layer 1 Defends Against

| Threat | Defense |
|--------|---------|
| C2 communication | IP not in allowlist -> DENY |
| Data exfiltration | Port not allowed -> DENY |
| Reverse shell | Port not allowed -> DENY |
| Connection flood | Concurrency cap -> bounded |
| Engine disable | No disable API, fail-closed latch |
| Engine crash | Error = permanent DENY-all |

---

# 11. Known Limitations (Phase 1)

| Limitation | Impact | Resolution |
|------------|--------|------------|
| No DNS interception | Attacker could resolve allowed domain to rogue IP | Phase 2: DNS allowlist |
| No UDP enforcement | UDP traffic unrestricted | Phase 2: UDP check |
| No rate limiting | Rapid connect/disconnect cycles unbounded | Phase 2: Sliding window |
| No manifest integrity check | Theoretical memory corruption risk | Phase 2: CRC32 |
| Within-policy exfiltration | Data can be sent to allowed endpoints | By design (server-side detection) |

---

# 12. Roadmap

## Phase 1 (Current) - Minimal TCP Enforcement
- Deny-by-default TCP
- IP/port allowlist
- Concurrency cap
- Fail-closed
- 3-line integration

## Phase 2 - Full Layer 1
- DNS interception + domain allowlist
- UDP enforcement
- Rate limiting (sliding window)
- CRC32 manifest integrity
- Anti-DNS-rebinding
- Per-endpoint concurrency caps

## Phase 3 - Hardening
- TLS certificate pinning
- MPU-protected state variables
- Secure boot integration
- Flash encryption

## Phase 4 - Ecosystem
- ESP-IDF component registry
- PlatformIO library
- OTA policy updates (signed manifests)
- Fleet management / telemetry

---

# 13. Key Takeaways

1. **IoTGuard is the last line of defense** - it works even when firmware is fully compromised
2. **Deny by default** - nothing goes out unless you explicitly allow it
3. **Fail closed** - errors make it stricter, never weaker
4. **Minimal footprint** - 208 bytes RAM, 275 lines of code
5. **Zero configuration at runtime** - policy is compiled in, no attack surface
6. **3-line integration** - drop it into any ESP32 project instantly
7. **Deterministic** - no false positives, no false negatives, no ML needed
