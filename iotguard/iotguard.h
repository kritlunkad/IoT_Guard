/**
 * @file iotguard.h
 * @brief IoTGuard — Layer 1 egress enforcement for ESP32.
 *
 * Usage:
 *     #include "iotguard.h"
 *     iotguard_init();
 *     iotguard_start();
 *
 * That's it. All outbound TCP is enforced automatically.
 */

#ifndef IOTGUARD_H
#define IOTGUARD_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Initialize the enforcement engine.
 * Must be called before any networking.
 * On failure, all outbound connections are permanently blocked.
 *
 * @return true on success, false on failure (fail-closed).
 */
bool iotguard_init(void);

/**
 * Start enforcement — hooks into the TCP connect path.
 * After this call, every outbound TCP connection is checked
 * against the compiled policy. Unauthorized connections are denied.
 *
 * @return true on success, false on failure (fail-closed).
 */
bool iotguard_start(void);

/**
 * Check if a TCP connection to (ip, port) is allowed.
 * Called automatically by the hook — you don't need to call this.
 *
 * @return true if allowed, false if denied.
 */
bool iotguard_check_tcp(uint32_t dest_ip, uint16_t dest_port);

/**
 * Notify that a connection was closed (frees concurrency slot).
 */
void iotguard_conn_closed(uint32_t dest_ip, uint16_t dest_port);

/**
 * Query engine state.
 */
bool iotguard_is_active(void);
bool iotguard_is_failed(void);

/**
 * Get current active connection count.
 */
int iotguard_active_connections(void);

/**
 * Reset all engine state (testing only).
 */
void iotguard_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* IOTGUARD_H */
