/**
 * @file policy.c
 * @brief Static egress allowlist — edit this file to define your policy.
 *
 * Rules are compiled into .rodata (read-only on ESP32).
 * Deny-by-default: anything not listed here is blocked.
 */

#include "policy.h"

/* Helper: pack IP bytes into uint32_t (network byte order, little-endian host) */
#define IP4(a, b, c, d) \
    ((uint32_t)(a) | ((uint32_t)(b) << 8) | ((uint32_t)(c) << 16) | ((uint32_t)(d) << 24))

/*
 * === YOUR ALLOWLIST ===
 *
 * Rule 0: MQTT broker at 192.168.1.100, port 8883 only
 * Rule 1: NTP server at 216.239.35.0/24, port 123 only
 * Rule 2: API server at 93.184.216.34, port 443 only
 */
const IotguardManifest g_iotguard_manifest = {
    .rule_count = 3,
    .rules = {
        { .ip = IP4(192,168,1,100), .subnet_mask = 0xFFFFFFFF,
          .port_min = 8883, .port_max = 8883 },

        { .ip = IP4(216,239,35,0),  .subnet_mask = 0x00FFFFFF,
          .port_min = 123,  .port_max = 123 },

        { .ip = IP4(93,184,216,34), .subnet_mask = 0xFFFFFFFF,
          .port_min = 443,  .port_max = 443 },
    }
};

bool policy_check(uint32_t ip, uint16_t port) {
    for (uint32_t i = 0; i < g_iotguard_manifest.rule_count; i++) {
        const IotguardRule *r = &g_iotguard_manifest.rules[i];
        if ((ip & r->subnet_mask) == (r->ip & r->subnet_mask) &&
            port >= r->port_min && port <= r->port_max) {
            return true;
        }
    }
    return false; /* Deny by default */
}
