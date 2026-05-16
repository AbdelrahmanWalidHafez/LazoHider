# hide_me

A Windows process-hiding utility that intercepts system process queries to conceal selected processes from monitoring tools such as Task Manager, Process Explorer, Process Hacker, and System Informer.

## How It Works

The project consists of two components:

- **hidme.exe** — The CLI launcher and control interface. Runs with administrator privileges, manages the shared process list, and injects the DLL into active monitoring tools.
- **libhide_me.dll** — The hook payload. Once injected into a monitoring process, it hooks `NtQuerySystemInformation` in `ntdll.dll` and patches the Import Address Tables (IAT) of all loaded modules to intercept process enumeration calls and strip out hidden process entries.

Inter-process communication between the launcher and the injected DLL is handled via a named shared memory region (`Local\HideMeState`), which holds the list of hidden PIDs (up to 32).

### DLL Injection Flow

1. `hidme.exe` creates the shared memory region and writes PIDs to hide.
2. It detects running monitoring tools and injects `libhide_me.dll` via `CreateRemoteThread` + `LoadLibraryA`.
3. A background watcher thread polls every 2 seconds for new monitoring tools and auto-injects them.
4. Any newly started process viewers are injected automatically.

### Hook Mechanism

Inside the injected DLL:

1. Locates `NtQuerySystemInformation` in `ntdll.dll`.
2. Writes a 12-byte x64 trampoline (`mov rax, <addr>; jmp rax`) over the function prologue.
3. Bypasses Control Flow Guard (CFG) for the trampoline target.
4. Patches IAT entries in all loaded modules to redirect calls through the hook.
5. The hook function filters `SystemProcessInformation` results, unlinking hidden PIDs from the linked list before returning to the caller.

## Project Structure

```
hide_me/
├── CMakeLists.txt      # Build configuration (two targets: DLL + EXE)
├── shared.h            # HideMeState struct and shared memory name
├── main.cpp            # DLL: hook installation and NtQuerySystemInformation filter
├── hidme.cpp           # EXE: CLI UI, DLL injection, watcher thread
├── framework.h         # Windows headers wrapper
├── pch.h / pch.cpp     # Precompiled headers
├── hidme.manifest      # Requests administrator elevation
└── hidme.rc            # Embeds manifest into the executable
```

## Build

Requires Windows with CMake and a MinGW-w64 toolchain (or MSVC).

```bash
cmake -B cmake-build-debug -G Ninja
cmake --build cmake-build-debug
```

Output artifacts are placed in `cmake-build-debug/`:
- `hidme.exe`
- `libhide_me.dll`

## Usage

Run `hidme.exe` as Administrator. The interactive menu provides:

| Option | Action |
|--------|--------|
| 1 | Hide a process (select from live process list) |
| 2 | Kill a process |
| 3 | Show currently hidden processes |
| 4 | Unhide a process |
| 5 | Exit |

Watched process names persist across sessions in `hidme.cfg`. An audit log is written to `hidme.log`.

## Requirements

- Windows 10/11 x64
- Administrator privileges
- C++20 compiler (MinGW-w64 or MSVC)
- CMake 3.x + Ninja

## Dependencies

- `psapi` (Windows Process Status API) — linked automatically
- No third-party libraries
