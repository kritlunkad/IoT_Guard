/**
 * @file policy.h
 * @brief Static egress policy manifest — compile-time IP/port allowlist.
 */

#ifndef IOTGUARD_POLICY_H
#define IOTGUARD_POLICY_H

#include <stdint.h>
#include <stdbool.h>

/* Maximum allowlist rules (tune for your deployment) */
#define IOTGUARD_MAX_RULES 16

/* A single allowlist entry */
typedef struct {
    uint32_t ip;            /* Allowed IP (network byte order) */
    uint32_t subnet_mask;   /* Subnet mask (0xFFFFFFFF = exact) */
    uint16_t port_min;      /* Port range start (inclusive) */
    uint16_t port_max;      /* Port range end   (inclusive) */
} IotguardRule;

/* Policy manifest (const — lives in .rodata on MCU) */
typedef struct {
    uint32_t     rule_count;
    IotguardRule rules[IOTGUARD_MAX_RULES];
} IotguardManifest;

/* Global manifest instance (defined in policy.c) */
extern const IotguardManifest g_iotguard_manifest;

/**
 * Check if (ip, port) is allowed by policy.
 * @return true if allowed, false if denied.
 */
bool policy_check(uint32_t ip, uint16_t port);

#endif /* IOTGUARD_POLICY_H */
