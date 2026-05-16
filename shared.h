#pragma once
#include <windows.h>

#define SHARED_MEM_NAME "Local\\HideMeState"
#define MAX_HIDDEN 32

struct HideMeState {
    DWORD hiddenCount;
    DWORD hiddenPids[MAX_HIDDEN];
};
