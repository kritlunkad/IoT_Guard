/**
 * @file test_main.c
 * @brief IoTGuard Phase 1 - attack validation and unit tests.
 */

#include <stdio.h>
#include "../iotguard/iotguard.h"
#include "../iotguard/policy.h"

/* -- Minimal test framework ------------------------------- */

static int g_pass = 0, g_fail = 0;

#define TEST(cond, msg) do { \
    if (cond) { printf("  PASS: %s\n", msg); g_pass++; } \
    else      { printf("  FAIL: %s (line %d)\n", msg, __LINE__); g_fail++; } \
} while(0)

#define IP4(a,b,c,d) \
    ((uint32_t)(a)|((uint32_t)(b)<<8)|((uint32_t)(c)<<16)|((uint32_t)(d)<<24))

/* -- Unit Tests ------------------------------------------- */

static void test_policy(void) {
    printf("\n=== Policy Tests ===\n");

    TEST(policy_check(IP4(192,168,1,100), 8883),  "Allowed IP+port passes");
    TEST(!policy_check(IP4(192,168,1,100), 80),    "Allowed IP, wrong port denied");
    TEST(!policy_check(IP4(10,0,0,1), 8883),       "Undeclared IP denied");
    TEST(policy_check(IP4(216,239,35,4), 123),     "Subnet match passes");
    TEST(!policy_check(IP4(216,239,36,4), 123),    "Outside subnet denied");
    TEST(policy_check(IP4(93,184,216,34), 443),    "API server IP+port passes");
    TEST(!policy_check(IP4(93,184,216,34), 80),    "API server wrong port denied");
}

static void test_engine_basics(void) {
    printf("\n=== Engine Tests ===\n");

    /* Uninitialized -> deny */
    TEST(!iotguard_check_tcp(IP4(192,168,1,100), 8883),
         "Uninitialized engine denies everything");

    /* Init + start */
    TEST(iotguard_init(),  "Init succeeds");
    TEST(iotguard_start(), "Start succeeds");
    TEST(iotguard_is_active(), "Engine is active");

    /* Allowed connection */
    TEST(iotguard_check_tcp(IP4(192,168,1,100), 8883),
         "Allowed endpoint passes");
    iotguard_conn_closed(IP4(192,168,1,100), 8883);

    /* Denied connection */
    TEST(!iotguard_check_tcp(IP4(10,0,0,1), 80),
         "Undeclared endpoint denied");
}

/* -- Attack Validation ------------------------------------ */

static void test_attack_undeclared_ip(void) {
    printf("\n=== Attack: Undeclared IP Connect ===\n");
    iotguard_init(); iotguard_start();

    TEST(!iotguard_check_tcp(IP4(203,0,113,1), 443),   "C2 server -> BLOCKED");
    TEST(!iotguard_check_tcp(IP4(198,51,100,1), 8080),  "Random IP -> BLOCKED");
    TEST(!iotguard_check_tcp(IP4(172,16,0,1), 9999),    "Internal IP -> BLOCKED");
}

static void test_attack_undeclared_port(void) {
    printf("\n=== Attack: Undeclared Port ===\n");
    iotguard_init(); iotguard_start();

    TEST(!iotguard_check_tcp(IP4(192,168,1,100), 22),   "SSH on allowed IP -> BLOCKED");
    TEST(!iotguard_check_tcp(IP4(192,168,1,100), 80),   "HTTP on allowed IP -> BLOCKED");
    TEST(!iotguard_check_tcp(IP4(192,168,1,100), 4444), "Reverse shell port -> BLOCKED");
    TEST(iotguard_check_tcp(IP4(192,168,1,100), 8883),  "Correct port -> ALLOWED");
    iotguard_conn_closed(IP4(192,168,1,100), 8883);
}

static void test_attack_concurrency_flood(void) {
    printf("\n=== Attack: Concurrency Flood ===\n");
    iotguard_init(); iotguard_start();

    int allowed = 0;
    for (int i = 0; i < 20; i++) {
        if (iotguard_check_tcp(IP4(192,168,1,100), 8883))
            allowed++;
    }
    printf("    Allowed %d / 20 attempts (cap = 8)\n", allowed);
    TEST(allowed == 8, "Concurrency capped at 8");

    for (int i = 0; i < allowed; i++)
        iotguard_conn_closed(IP4(192,168,1,100), 8883);
    TEST(iotguard_active_connections() == 0, "All connections released");
    TEST(iotguard_check_tcp(IP4(192,168,1,100), 8883), "New conn allowed after release");
    iotguard_conn_closed(IP4(192,168,1,100), 8883);
}

static void test_attack_fail_closed(void) {
    printf("\n=== Attack: Fail-Closed Behavior ===\n");

    /* Start from a fully reset (virgin) state */
    iotguard_reset();
    TEST(!iotguard_check_tcp(IP4(192,168,1,100), 8883), "Before init -> DENIED");

    iotguard_init();
    TEST(!iotguard_check_tcp(IP4(192,168,1,100), 8883), "After init, before start -> DENIED");

    iotguard_start();
    TEST(iotguard_check_tcp(IP4(192,168,1,100), 8883),  "After start -> ALLOWED");
    iotguard_conn_closed(IP4(192,168,1,100), 8883);
}

/* -- Main ------------------------------------------------- */

int main(void) {
    printf("============================================\n");
    printf("  IoTGuard Phase 1 - Test Suite\n");
    printf("============================================\n");

    test_policy();
    test_engine_basics();
    test_attack_undeclared_ip();
    test_attack_undeclared_port();
    test_attack_concurrency_flood();
    test_attack_fail_closed();

    printf("\n============================================\n");
    printf("  Results: %d passed, %d failed\n", g_pass, g_fail);
    printf("============================================\n");
    return g_fail > 0 ? 1 : 0;
}
