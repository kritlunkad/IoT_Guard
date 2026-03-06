cmake_minimum_required(VERSION 3.10)
project(iotguard C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
add_compile_options(-Wall -Wextra -Werror -Wpedantic)

# IoTGuard library
add_library(iotguard STATIC
    iotguard/iotguard.c
    iotguard/policy.c
)
target_include_directories(iotguard PUBLIC iotguard)

# Tests
add_executable(iotguard_tests tests/test_main.c)
target_link_libraries(iotguard_tests iotguard)

# Demo
add_executable(iotguard_demo demo/windows_sim.c)
target_link_libraries(iotguard_demo iotguard)
