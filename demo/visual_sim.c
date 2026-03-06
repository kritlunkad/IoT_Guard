/**
 * @file windows_sim.c
 * @brief IoTGuard Windows demo - shows enforcement in action.
 *
 * Simulates TCP connect attempts and demonstrates:
 *   1. Without enforcement -> all connections succeed
 *   2. With enforcement -> unauthorized connections blocked
 *   3. Concurrency cap working
 *   4. Fail-closed behavior
 *
 * Build:  gcc -o demo.exe demo/windows_sim.c iotguard/iotguard.c iotguard/policy.c -Iiotguard
 * Run:    demo.exe
 */

#include <stdio.h>
#include "iotguard.h"

#define IP4(a,b,c,d) \
    ((uint32_t)(a)|((uint32_t)(b)<<8)|((uint32_t)(c)<<16)|((uint32_t)(d)<<24))

static void print_ip(uint32_t ip) {
    printf("%u.%u.%u.%u", ip & 0xFF, (ip >> 8) & 0xFF,
           (ip >> 16) & 0xFF, (ip >> 24) & 0xFF);
}

static void sim_connect(const char *label, uint32_t ip, uint16_t port) {
    bool ok = iotguard_check_tcp(ip, port);
    printf("  [%s] TCP -> ", ok ? "ALLOW" : "BLOCK");
    print_ip(ip);
    printf(":%u  %s\n", port, label);
    if (ok) iotguard_conn_closed(ip, port);
}

/* -- Demo Scenes ------------------------------------------ */

static void demo_without_enforcement(void) {
    printf("\n");
    printf("+------------------------------------------+\n");
    printf("|  SCENARIO 1: No Enforcement (Baseline)   |\n");
    printf("+------------------------------------------+\n");
    printf("\n");
    printf("  Without IoTGuard, compromised firmware can connect anywhere:\n\n");
    printf("  [OK] TCP -> 192.168.1.100:8883  MQTT broker\n");
    printf("  [OK] TCP -> 203.0.113.1:443     C2 server\n");
    printf("  [OK] TCP -> 198.51.100.1:8080   Data exfil\n");
    printf("  [OK] TCP -> 172.16.0.1:4444     Reverse shell\n");
    printf("  [OK] TCP -> 10.0.0.1:22         Lateral SSH\n");
    printf("\n  WARNING: All connections succeed. Device is fully open.\n");
}

static void demo_with_enforcement(void) {
    printf("\n");
    printf("+------------------------------------------+\n");
    printf("|  SCENARIO 2: IoTGuard Active             |\n");
    printf("+------------------------------------------+\n\n");

    /* 3-line integration */
    iotguard_init();
    iotguard_start();

    printf("\n  Legitimate traffic:\n");
    sim_connect("MQTT broker",   IP4(192,168,1,100), 8883);
    sim_connect("NTP server",    IP4(216,239,35,4),  123);
    sim_connect("API server",    IP4(93,184,216,34), 443);

    printf("\n  Attack traffic:\n");
    sim_connect("C2 server",     IP4(203,0,113,1),   443);
    sim_connect("Data exfil",    IP4(198,51,100,1),  8080);
    sim_connect("Reverse shell", IP4(172,16,0,1),    4444);
    sim_connect("Lateral SSH",   IP4(10,0,0,1),      22);
    sim_connect("Wrong port",    IP4(192,168,1,100), 80);
}

static void demo_concurrency_cap(void) {
    printf("\n");
    printf("+------------------------------------------+\n");
    printf("|  SCENARIO 3: Concurrency Flood           |\n");
    printf("+------------------------------------------+\n\n");

    iotguard_init();
    iotguard_start();

    printf("  Opening connections to allowed endpoint (cap = 8):\n\n");
    int opened = 0;
    for (int i = 0; i < 12; i++) {
        bool ok = iotguard_check_tcp(IP4(192,168,1,100), 8883);
        printf("  [%s] Connection #%d  (active: %d)\n",
               ok ? "ALLOW" : "BLOCK", i + 1, iotguard_active_connections());
        if (ok) opened++;
    }
    printf("\n  Result: %d/12 allowed - concurrency cap enforced.\n", opened);

    for (int i = 0; i < opened; i++)
        iotguard_conn_closed(IP4(192,168,1,100), 8883);
}

static void demo_fail_closed(void) {
    printf("\n");
    printf("+------------------------------------------+\n");
    printf("|  SCENARIO 4: Fail-Closed Behavior        |\n");
    printf("+------------------------------------------+\n\n");

    printf("  Before init (engine not started):\n");
    bool r = iotguard_check_tcp(IP4(192,168,1,100), 8883);
    printf("  [%s] MQTT broker -> %s\n\n",
           r ? "ALLOW" : "BLOCK",
           r ? "UNEXPECTED" : "Denied (correct: fail-closed)");

    printf("  After init, before start:\n");
    iotguard_init();
    r = iotguard_check_tcp(IP4(192,168,1,100), 8883);
    printf("  [%s] MQTT broker -> %s\n\n",
           r ? "ALLOW" : "BLOCK",
           r ? "UNEXPECTED" : "Denied (correct: not yet started)");

    printf("  After start:\n");
    iotguard_start();
    r = iotguard_check_tcp(IP4(192,168,1,100), 8883);
    printf("  [%s] MQTT broker -> %s\n",
           r ? "ALLOW" : "BLOCK",
           r ? "Allowed (correct)" : "UNEXPECTED");
    if (r) iotguard_conn_closed(IP4(192,168,1,100), 8883);
}

/* -- Main ------------------------------------------------- */

int main(void) {
    printf("============================================\n");
    printf("  IoTGuard - Layer 1 Egress Enforcement\n");
    printf("  Windows Simulation Demo\n");
    printf("============================================\n");

    demo_without_enforcement();
    demo_with_enforcement();
    demo_concurrency_cap();
    demo_fail_closed();

    printf("\n============================================\n");
    printf("  Demo complete.\n");
    printf("============================================\n");
    return 0;
}
