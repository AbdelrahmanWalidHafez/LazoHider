cmake_minimum_required(VERSION 4.1)
project(hide_me)

set(CMAKE_CXX_STANDARD 20)

# ── DLL (injected into Task Manager) ─────────────────────────────────────────
add_library(hide_me SHARED main.cpp framework.h pch.h pch.cpp shared.h)
target_link_options(hide_me PRIVATE -static-libgcc -static-libstdc++ -static)
target_link_libraries(hide_me psapi)

# ── CLI (lazoHider) ───────────────────────────────────────────────────────────
add_executable(hidme hidme.cpp hidme.rc shared.h)
target_link_options(hidme PRIVATE -static-libgcc -static-libstdc++ -static)
