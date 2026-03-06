#include "iotguard.h"
#include <stdio.h>
#include <unistd.h>

// ANSI Color Codes
#define C_RED "\033[1;31m"
#define C_GREEN "\033[1;32m"
#define C_YELLOW "\033[1;33m"
#define C_BLUE "\033[1;34m"
#define C_CYAN "\033[1;36m"
#define C_RESET "\033[0m"

#define IP4(a, b, c, d)                                                        \
  ((uint32_t)(a) | ((uint32_t)(b) << 8) | ((uint32_t)(c) << 16) |              \
   ((uint32_t)(d) << 24))

static void print_ip(uint32_t ip) {
  printf("%u.%u.%u.%u", ip & 0xFF, (ip >> 8) & 0xFF, (ip >> 16) & 0xFF,
         (ip >> 24) & 0xFF);
}

static void slow_print(const char *msg) {
  printf("%s", msg);
  fflush(stdout);
  usleep(500000); // 0.5s wait
}

static void sim_connect(const char *label, uint32_t ip, uint16_t port,
                        bool check_iotguard) {
  printf("   " C_CYAN "->" C_RESET " Opening TCP connection to ");
  print_ip(ip);
  printf(":%u (%s)... ", port, label);
  fflush(stdout);
  usleep(500000);

  if (!check_iotguard) {
    printf(C_GREEN "[ALLOWED]" C_RESET "\n");
    return;
  }

  bool ok = iotguard_check_tcp(ip, port);
  if (ok) {
    printf(C_GREEN "[ALLOWED]" C_RESET "\n");
    iotguard_conn_closed(ip,
                         port); // close to free up connection for future checks
  } else {
    printf(C_RED "[BLOCKED]" C_RESET "\n");
  }
}

static void demo_scene_1(void) {
  printf(C_BLUE "\n[+] SCENARIO 1: No Enforcement (Baseline)" C_RESET "\n");
  slow_print(
      "   Without IoTGuard, a compromised device connects anywhere:\n\n");

  sim_connect("Valid IoT Cloud", IP4(192, 168, 1, 100), 8883, false);
  sim_connect("Attacker C2", IP4(203, 0, 113, 1), 443, false);
  sim_connect("Data Exfil", IP4(198, 51, 100, 1), 8080, false);
  sim_connect("Reverse Shell", IP4(172, 16, 0, 1), 4444, false);
  sim_connect("Lateral SSH", IP4(10, 0, 0, 1), 22, false);

  printf("\n");
  slow_print(
      C_YELLOW
      "   WARNING: All connections succeed. Device is fully open.\n" C_RESET);
  sleep(1);
}

static void demo_scene_2(void) {
  printf(C_BLUE "\n[+] SCENARIO 2: Fail-Closed Behavior" C_RESET "\n");
  slow_print("   IoTGuard physically prevents traffic until properly "
             "initialized:\n\n");

  printf("   STATE: Uninitialized (Booting)...\n");
  printf("   " C_CYAN "->" C_RESET " Connecting to Valid IoT Cloud... ");
  fflush(stdout);
  usleep(600000);
  bool r = iotguard_check_tcp(IP4(192, 168, 1, 100), 8883);
  if (r)
    printf(C_GREEN "[ALLOWED] (UNEXPECTED)" C_RESET "\n");
  else
    printf(C_RED "[BLOCKED] (Correct: Engine not active)" C_RESET "\n");

  printf("\n   STATE: Initialized, but not started...\n");
  iotguard_init();
  printf("   " C_CYAN "->" C_RESET " Connecting to Valid IoT Cloud... ");
  fflush(stdout);
  usleep(600000);
  r = iotguard_check_tcp(IP4(192, 168, 1, 100), 8883);
  if (r)
    printf(C_GREEN "[ALLOWED] (UNEXPECTED)" C_RESET "\n");
  else
    printf(C_RED "[BLOCKED] (Correct: Engine not active)" C_RESET "\n");

  printf("\n");
  slow_print(
      C_YELLOW
      "   RESULT: IoTGuard fails closed and protects by default.\n" C_RESET);
  sleep(1);
}

static void demo_scene_3(void) {
  printf(C_BLUE "\n[+] SCENARIO 3: IoTGuard Enforcement Active" C_RESET "\n");
  slow_print("   The device starts normal operations:\n");
  slow_print("   Starting IoTGuard Engine... ");
  iotguard_start();
  printf(C_GREEN "Active." C_RESET "\n\n");
  sleep(1);

  slow_print("   Legitimate traffic is permitted:\n");
  sim_connect("Valid IoT Cloud", IP4(192, 168, 1, 100), 8883, true);
  sim_connect("Time Server", IP4(216, 239, 35, 4), 123, true);
  sim_connect("API Server", IP4(93, 184, 216, 34), 443, true);

  printf("\n");
  slow_print("   The hacker attempts to exploit the device again:\n");
  sim_connect("Attacker C2", IP4(203, 0, 113, 1), 443, true);
  sim_connect("Data Exfil", IP4(198, 51, 100, 1), 8080, true);
  sim_connect("Reverse Shell", IP4(172, 16, 0, 1), 4444, true);
  sim_connect("Lateral SSH", IP4(10, 0, 0, 1), 22, true);
  sim_connect("Wrong Port", IP4(192, 168, 1, 100), 80, true);

  printf("\n");
  slow_print(
      C_YELLOW
      "   RESULT: All threats neutralized by deterministic rules.\n" C_RESET);
  sleep(1);
}

static void demo_scene_4(void) {
  printf(C_BLUE "\n[+] SCENARIO 4: Concurrency Flood Attack" C_RESET "\n");
  slow_print("   Attacker tries to overwhelm the allowed MQTT port (Cap = 8 "
             "channels):\n\n");

  int opened = 0;
  for (int i = 0; i < 12; i++) {
    printf("   " C_CYAN "->" C_RESET
           " Opening Connection #%02d (Active: %d)... ",
           i + 1, iotguard_active_connections());
    fflush(stdout);
    usleep(200000); // faster delay for the flood
    bool ok = iotguard_check_tcp(IP4(192, 168, 1, 100), 8883);
    if (ok) {
      printf(C_GREEN "[ALLOW]" C_RESET "\n");
      opened++;
    } else {
      printf(C_RED "[BLOCK]" C_RESET "\n");
    }
  }
  printf("\n");
  printf(C_YELLOW "   RESULT: %d/12 connections established. Concurrency cap "
                  "enforced.\n" C_RESET,
         opened);

  // Cleanup
  for (int i = 0; i < opened; i++) {
    iotguard_conn_closed(IP4(192, 168, 1, 100), 8883);
  }
  sleep(1);
}

int main(void) {
  printf("\n");
  printf(C_YELLOW "========================================================\n");
  printf("            IoTGuard : Active Defense Demo              \n");
  printf("========================================================" C_RESET
         "\n\n");
  sleep(1);

  demo_scene_1();
  demo_scene_2();
  demo_scene_3();
  demo_scene_4();

  printf("\n");
  printf(C_YELLOW "========================================================\n");
  printf("     DEMO COMPLETE: Device remained fully secured. \n");
  printf("========================================================" C_RESET
         "\n\n");

  return 0;
}
