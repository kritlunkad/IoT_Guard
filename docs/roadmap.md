# Roadmap - IoTGuard

## Phase 1 (Current) - Minimal TCP Enforcement
- [x] Deny-by-default outbound TCP
- [x] Static IP/port allowlist
- [x] Global concurrency cap (8)
- [x] Fail-closed behavior
- [x] 3-line integration API
- [x] Windows demo

## Phase 2 - Full Layer 1
- [ ] DNS interception and domain allowlist
- [ ] UDP enforcement
- [ ] Per-endpoint concurrency caps
- [ ] Connection rate limiting (sliding window)
- [ ] CRC32 manifest integrity verification
- [ ] Anti-DNS-rebinding (IP stickiness)
- [ ] DNS rate limiting
- [ ] Saturating arithmetic for all counters
- [ ] HAL abstraction for ESP32 portability

## Phase 3 - Hardening
- [ ] TLS certificate pinning (optional)
- [ ] MPU-protected state variables
- [ ] Secure boot integration guide
- [ ] Flash encryption integration
- [ ] Production logging (UART/serial)

## Phase 4 - Ecosystem
- [ ] ESP-IDF component registry package
- [ ] PlatformIO library
- [ ] OTA policy update mechanism (signed manifests)
- [ ] Fleet management integration
- [ ] Metrics/telemetry for connection decisions
