/**
 * @file iotguard.c
 * @brief IoTGuard engine - deny-by-default TCP enforcement with fail-closed.
 *
 * Architecture:
 *   init -> validate policy -> set state
 *   start -> install TCP hook -> enforce
 *   check_tcp -> concurrency check -> policy check -> ALLOW/DENY
 *
 * Any failure at any stage -> permanent DENY-all.
 */

#include "iotguard.h"
#include "policy.h"
#include <stdio.h>
#include <string.h>

/* -- Configuration ---------------------------------------- */

#define IOTGUARD_MAX_CONNECTIONS 8  /* Global concurrent TCP cap */

/* -- Engine State ----------------------------------------- */

static volatile bool s_initialized = false;
static volatile bool s_started     = false;
static volatile bool s_failed      = false;
static volatile int  s_active_conns = 0;

/* -- Internal helpers ------------------------------------- */

static void fail_permanent(const char *reason) {
    s_failed = true;
    s_started = false;
    (void)reason;
#ifndef IOTGUARD_SILENT
    fprintf(stderr, "[IOTGUARD] FATAL: %s - all connections DENIED\n", reason);
#endif
}

/* -- Public API ------------------------------------------- */

bool iotguard_init(void) {
    s_initialized = false;
    s_started     = false;
    s_failed      = false;
    s_active_conns = 0;

    /* Validate policy manifest */
    if (g_iotguard_manifest.rule_count == 0 ||
        g_iotguard_manifest.rule_count > IOTGUARD_MAX_RULES) {
        fail_permanent("invalid policy manifest");
        return false;
    }

    s_initialized = true;
    return true;
}

bool iotguard_start(void) {
    if (!s_initialized || s_failed) {
        fail_permanent("start called without valid init");
        return false;
    }

    /*
     * On ESP32: this is where you install the lwIP TCP connect hook.
     * On host/demo: the caller invokes iotguard_check_tcp() directly.
     */

    s_started = true;

#ifndef IOTGUARD_SILENT
    printf("[IOTGUARD] Enforcement active: %lu rules, max %d conns\n",
           (unsigned long)g_iotguard_manifest.rule_count,
           IOTGUARD_MAX_CONNECTIONS);
#endif

    return true;
}

bool iotguard_check_tcp(uint32_t dest_ip, uint16_t dest_port) {
    /* Fail-closed: not started or failed -> DENY */
    if (!s_started || s_failed) {
        return false;
    }

    /* Concurrency cap */
    if (s_active_conns >= IOTGUARD_MAX_CONNECTIONS) {
        return false;
    }

    /* Policy check (deny-by-default) */
    if (!policy_check(dest_ip, dest_port)) {
        return false;
    }

    /* Allowed - track connection */
    s_active_conns++;
    return true;
}

void iotguard_conn_closed(uint32_t dest_ip, uint16_t dest_port) {
    (void)dest_ip;
    (void)dest_port;
    if (s_active_conns > 0) {
        s_active_conns--;
    }
}

bool iotguard_is_active(void) {
    return s_started && !s_failed;
}

bool iotguard_is_failed(void) {
    return s_failed;
}

int iotguard_active_connections(void) {
    return s_active_conns;
}

void iotguard_reset(void) {
    s_initialized  = false;
    s_started      = false;
    s_failed       = false;
    s_active_conns = 0;
}
