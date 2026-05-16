#include <windows.h>
#include <TlHelp32.h>
#include <iostream>
#include <string>
#include <vector>
#include <set>
#include <mutex>
#include <atomic>
#include <algorithm>
#include <fstream>
#include <filesystem>
#include "shared.h"



static void setColor(int c) {
    SetConsoleTextAttribute(GetStdHandle(STD_OUTPUT_HANDLE), (WORD)c);
}
static constexpr int WHITE  = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;
static constexpr int BRIGHT = WHITE | FOREGROUND_INTENSITY;
static constexpr int GREEN  = FOREGROUND_GREEN | FOREGROUND_INTENSITY;
static constexpr int RED    = FOREGROUND_RED | FOREGROUND_INTENSITY;
static constexpr int BLUE   = FOREGROUND_BLUE | FOREGROUND_INTENSITY;
static constexpr int YELLOW   = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY;
static constexpr int SELECTED = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE |
                                 FOREGROUND_INTENSITY | BACKGROUND_BLUE;

static void banner() {
    SetConsoleOutputCP(CP_UTF8);
    setColor(GREEN);
    std::cout <<
        "\n"
        "   _                    _   _ _     _           \n"
        "  | |    __ _ _______  | | | (_) __| | ___ _ __ \n"
        "  | |   / _` |_  / _ \\ | |_| | |/ _` |/ _ \\ '__|\n"
        "  | |__| (_| |/ / (_) ||  _  | | (_| |  __/ |   \n"
        "  |_____\\__,_/___\\___/ |_| |_|_|\\__,_|\\___|_|   \n"
        "\n";
    setColor(BLUE);
    std::cout << "  :: lazoHider ::";
    setColor(WHITE);
    std::cout << "                         v1.0 - Process Hider\n";
    setColor(GREEN);
    std::cout << "  -------------------------------------------------------\n\n";
    setColor(WHITE);
}

static void log(const char* level, const std::string& msg, int color = WHITE) {
    setColor(BRIGHT);
    std::cout << "  [";
    setColor(color);
    std::cout << level;
    setColor(BRIGHT);
    std::cout << "] " << msg << "\n";
    setColor(WHITE);
}



struct HiddenEntry { DWORD pid; std::string name; };

static std::mutex               g_mutex;
static std::mutex               g_logMutex;
static HANDLE                   g_hMap        = nullptr;
static std::vector<HiddenEntry> g_hidden;
static std::set<std::string>    g_watchNames;
static bool                     g_injected    = false;
static DWORD                    g_tmPid       = 0;
static std::string              g_dll;
static std::string              g_configPath;
static std::string              g_logPath;
static std::atomic<bool>        g_pickerActive{false};

static std::string toLower(std::string s) {
    for (char& c : s) c = (char)tolower((unsigned char)c);
    return s;
}



static void auditLog(const char* category, const std::string& msg) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char ts[32];
    snprintf(ts, sizeof(ts), "%04d-%02d-%02d %02d:%02d:%02d",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::lock_guard<std::mutex> lk(g_logMutex);
    std::ofstream f(g_logPath, std::ios::app);
    if (f) f << "[" << ts << "] [" << category << "] " << msg << "\n";
}


static void syncState() {
    if (!g_hMap) return;
    auto* p = (HideMeState*)MapViewOfFile(g_hMap, FILE_MAP_WRITE, 0, 0, sizeof(HideMeState));
    if (!p) return;
    p->hiddenCount = (DWORD)std::min(g_hidden.size(), (size_t)MAX_HIDDEN);
    for (size_t i = 0; i < p->hiddenCount; i++)
        p->hiddenPids[i] = g_hidden[i].pid;
    UnmapViewOfFile(p);
}


static void saveConfig() {
    std::ofstream f(g_configPath);
    for (auto& n : g_watchNames) f << n << "\n";
}

static void loadConfig() {
    std::ifstream f(g_configPath);
    if (!f) return;
    std::string line;
    while (std::getline(f, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
            line.pop_back();
        if (!line.empty()) g_watchNames.insert(toLower(line));
    }
    if (!g_watchNames.empty())
        log("INFO", "Loaded " + std::to_string(g_watchNames.size()) + " watched name(s) from config.", YELLOW);
}



static std::string getProcessName(DWORD pid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return "<unknown>";
    PROCESSENTRY32 e{}; e.dwSize = sizeof(e);
    if (Process32First(snap, &e))
        do { if (e.th32ProcessID == pid) { CloseHandle(snap); return e.szExeFile; } }
        while (Process32Next(snap, &e));
    CloseHandle(snap);
    return "<unknown>";
}

static DWORD findTaskmgr() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 e{}; e.dwSize = sizeof(e);
    if (Process32First(snap, &e))
        do { if (_stricmp(e.szExeFile, "Taskmgr.exe") == 0) { CloseHandle(snap); return e.th32ProcessID; } }
        while (Process32Next(snap, &e));
    CloseHandle(snap);
    return 0;
}

static bool isTmAlive() {
    if (!g_tmPid) return false;
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, g_tmPid);
    if (!hp) return false;
    DWORD code = 0; GetExitCodeProcess(hp, &code); CloseHandle(hp);
    return code == STILL_ACTIVE;
}

static bool inject(DWORD pid) {
    HANDLE hp = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_READ |
        PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hp) { log("ERR", "OpenProcess failed (" + std::to_string(GetLastError()) + ") — run as Administrator", RED); return false; }
    SIZE_T sz  = g_dll.size() + 1;
    LPVOID mem = VirtualAllocEx(hp, nullptr, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem || !WriteProcessMemory(hp, mem, g_dll.c_str(), sz, nullptr)) {
        log("ERR", "Memory write failed: " + std::to_string(GetLastError()), RED);
        auditLog("INJECT", "FAIL — memory write into PID " + std::to_string(pid) +
            " (err " + std::to_string(GetLastError()) + ")");
        CloseHandle(hp); return false;
    }
    auto* loadLib = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
    HANDLE ht = CreateRemoteThread(hp, nullptr, 0, loadLib, mem, 0, nullptr);
    if (!ht) {
        log("ERR", "CreateRemoteThread failed: " + std::to_string(GetLastError()), RED);
        auditLog("INJECT", "FAIL — CreateRemoteThread into PID " + std::to_string(pid) +
            " (err " + std::to_string(GetLastError()) + ")");
        VirtualFreeEx(hp, mem, 0, MEM_RELEASE); CloseHandle(hp); return false;
    }
    WaitForSingleObject(ht, INFINITE);
    CloseHandle(ht); VirtualFreeEx(hp, mem, 0, MEM_RELEASE); CloseHandle(hp);
    auditLog("INJECT", "OK   — DLL loaded into PID " + std::to_string(pid));
    return true;
}

static bool ensureInjected() {
    if (g_injected && isTmAlive()) return true;
    g_injected = false;
    DWORD pid = findTaskmgr();
    if (!pid) {
        log("INFO", "Task Manager not running. Launching it...", GREEN);
        ShellExecuteA(nullptr, "open", "taskmgr.exe", nullptr, nullptr, SW_SHOW);
        for (int i = 0; i < 20 && !pid; i++) { Sleep(500); pid = findTaskmgr(); }
    }
    if (!pid) { log("ERR", "Could not start Task Manager.", RED); return false; }
    g_tmPid = pid;
    log("INFO", "Task Manager PID = " + std::to_string(pid), GREEN);
    log("INFO", "Injecting hook...", GREEN);
    if (!inject(pid)) return false;
    Sleep(600);
    g_injected = true;
    return true;
}

static DWORD readPid(const std::string& prompt) {
    std::cout << "\n  " << prompt;
    setColor(GREEN);
    std::string s; std::cin >> s;
    setColor(WHITE);
    if (s.empty() || s.find_first_not_of("0123456789") != std::string::npos) {
        log("ERR", "Invalid PID.", RED); return 0;
    }
    return (DWORD)std::stoul(s);
}


static std::pair<DWORD, std::string> pickProcess(const char* title) {
    struct Entry { DWORD pid; std::string name; };
    std::vector<Entry> all;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32 e{}; e.dwSize = sizeof(e);
        if (Process32First(snap, &e)) do {
            all.push_back({ e.th32ProcessID, e.szExeFile });
        } while (Process32Next(snap, &e));
        CloseHandle(snap);
    }
    std::sort(all.begin(), all.end(), [](auto& a, auto& b){
        return _stricmp(a.name.c_str(), b.name.c_str()) < 0;
    });

    HANDLE hIn  = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD  oldMode;
    GetConsoleMode(hIn, &oldMode);
    SetConsoleMode(hIn, ENABLE_PROCESSED_INPUT);

    CONSOLE_CURSOR_INFO origCci;
    GetConsoleCursorInfo(hOut, &origCci);
    CONSOLE_CURSOR_INFO noCursor = {1, FALSE};
    SetConsoleCursorInfo(hOut, &noCursor);

    CONSOLE_SCREEN_BUFFER_INFO csbi;
    GetConsoleScreenBufferInfo(hOut, &csbi);
    SHORT startY = csbi.dwCursorPosition.Y;

    constexpr int VIEW       = 15;
    constexpr int TOTAL_ROWS = VIEW + 8;
    std::string filter;
    int sel = 0, top = 0;

    auto getFiltered = [&]() -> std::vector<Entry> {
        if (filter.empty()) return all;
        std::vector<Entry> r;
        std::string fl = toLower(filter);
        for (auto& p : all)
            if (toLower(p.name).find(fl) != std::string::npos ||
                std::to_string(p.pid).find(fl) != std::string::npos)
                r.push_back(p);
        return r;
    };

    auto redraw = [&](const std::vector<Entry>& procs) {
        SetConsoleCursorPosition(hOut, {0, startY});

        setColor(BRIGHT);
        std::cout << "\n  " << title << "\n";

        setColor(YELLOW); std::cout << "  Filter: ";
        setColor(GREEN);
        char sb[42]; snprintf(sb, sizeof(sb), "%-33s", (filter + "_").c_str());
        std::cout << sb;
        setColor(WHITE);
        char cb[24]; snprintf(cb, sizeof(cb), "  (%d shown)\n", (int)procs.size());
        std::cout << cb;

        setColor(BRIGHT);
        std::cout << "\n    PID        Process Name\n";
        setColor(FOREGROUND_GREEN | FOREGROUND_INTENSITY);
        std::cout << "  +-----------+-------------------------------------+\n";

        int drawn = 0;
        for (int i = top; i < (int)procs.size() && drawn < VIEW; i++, drawn++) {
            bool hi = (i == sel);
            setColor(hi ? SELECTED : WHITE);
            char row[58];
            snprintf(row, sizeof(row), "  %c %-9lu   %-37s",
                hi ? '>' : ' ', (unsigned long)procs[i].pid, procs[i].name.c_str());
            std::cout << row << "\n";
        }
        setColor(WHITE);
        for (; drawn < VIEW; drawn++) std::cout << std::string(55, ' ') << "\n";

        setColor(FOREGROUND_GREEN | FOREGROUND_INTENSITY);
        std::cout << "  +-----------+-------------------------------------+\n";
        setColor(GREEN);  std::cout << "  [Up][Dn][PgUp][PgDn]";
        setColor(WHITE);  std::cout << " scroll  ";
        setColor(GREEN);  std::cout << "[Enter]";
        setColor(WHITE);  std::cout << " select  ";
        setColor(RED);    std::cout << "[Esc]";
        setColor(WHITE);  std::cout << " cancel\n";
    };

    g_pickerActive = true;
    auto filtered = getFiltered();
    redraw(filtered);

    bool done = false, confirmed = false;
    while (!done) {
        INPUT_RECORD ir; DWORD nRead = 0;
        ReadConsoleInput(hIn, &ir, 1, &nRead);
        if (!nRead || ir.EventType != KEY_EVENT || !ir.Event.KeyEvent.bKeyDown) continue;

        WORD  vk  = ir.Event.KeyEvent.wVirtualKeyCode;
        WCHAR wch = ir.Event.KeyEvent.uChar.UnicodeChar;

        if      (vk == VK_ESCAPE) { done = true; }
        else if (vk == VK_RETURN) { if (!filtered.empty()) { confirmed = true; done = true; } }
        else if (vk == VK_UP) {
            if (sel > 0) { sel--; if (sel < top) top = sel; }
        }
        else if (vk == VK_DOWN) {
            if (sel < (int)filtered.size() - 1) { sel++; if (sel >= top + VIEW) top = sel - VIEW + 1; }
        }
        else if (vk == VK_PRIOR) {
            sel = std::max(0, sel - VIEW); top = std::max(0, top - VIEW);
        }
        else if (vk == VK_NEXT) {
            sel = std::min((int)filtered.size() - 1, sel + VIEW);
            top = std::max(0, sel - VIEW + 1);
        }
        else if (vk == VK_BACK) {
            if (!filter.empty()) { filter.pop_back(); filtered = getFiltered(); sel = 0; top = 0; }
        }
        else if (wch >= 32 && wch < 127) {
            filter += (char)wch; filtered = getFiltered(); sel = 0; top = 0;
        }

        if (!done) redraw(filtered);
    }

    SetConsoleCursorPosition(hOut, {0, startY});
    for (int i = 0; i < TOTAL_ROWS; i++) std::cout << std::string(60, ' ') << "\n";
    SetConsoleCursorPosition(hOut, {0, startY});

    SetConsoleCursorInfo(hOut, &origCci);
    SetConsoleMode(hIn, oldMode);
    g_pickerActive = false;

    if (confirmed && !filtered.empty())
        return { filtered[sel].pid, filtered[sel].name };
    return { 0, "" };
}




static const char* g_viewers[] = {
    "procexp.exe", "procexp64.exe", "processhacker.exe",
    "systeminformer.exe", "powershell.exe", "pwsh.exe", nullptr
};

static DWORD WINAPI watcherThread(LPVOID) {
    std::set<DWORD> injectedViewers;

    while (true) {
        Sleep(2000);

        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) continue;

        struct ProcInfo { DWORD pid; std::string name; std::string nameLow; };
        std::vector<ProcInfo> procs;
        std::set<DWORD> alive;

        PROCESSENTRY32 e{}; e.dwSize = sizeof(e);
        if (Process32First(snap, &e)) do {
            procs.push_back({ e.th32ProcessID, e.szExeFile, toLower(e.szExeFile) });
            alive.insert(e.th32ProcessID);
        } while (Process32Next(snap, &e));
        CloseHandle(snap);


        for (auto& proc : procs) {
            for (int i = 0; g_viewers[i]; i++) {
                if (proc.nameLow == g_viewers[i] && !injectedViewers.count(proc.pid)) {
                    if (!g_pickerActive)
                        log("INFO", "Detected " + proc.name + " — injecting hook...", YELLOW);
                    auditLog("VIEWER", "Detected " + proc.name + " (PID " + std::to_string(proc.pid) + ") — injecting");
                    if (inject(proc.pid))
                        injectedViewers.insert(proc.pid);
                    break;
                }
            }
        }


        for (auto it = injectedViewers.begin(); it != injectedViewers.end();)
            it = alive.count(*it) ? std::next(it) : injectedViewers.erase(it);

        {
            std::lock_guard<std::mutex> lk(g_mutex);
            bool changed = false;

            for (auto& proc : procs) {
                if (!g_watchNames.count(proc.nameLow)) continue;
                bool alreadyHidden = false;
                for (auto& h : g_hidden)
                    if (h.pid == proc.pid) { alreadyHidden = true; break; }
                if (!alreadyHidden) {
                    g_hidden.push_back({ proc.pid, proc.name });
                    if (!g_pickerActive)
                        log("AUTO", "Re-hiding " + proc.name + " (PID " + std::to_string(proc.pid) + ")", YELLOW);
                    auditLog("AUTO  ", "Re-hiding " + proc.name + " (PID " + std::to_string(proc.pid) + ")");
                    changed = true;
                }
            }

            for (auto it = g_hidden.begin(); it != g_hidden.end();) {
                if (!alive.count(it->pid)) { it = g_hidden.erase(it); changed = true; }
                else ++it;
            }

            if (changed) syncState();
        }
    }
    return 0;
}


int main() {
    banner();

    char _exeBuf[MAX_PATH]; GetModuleFileNameA(nullptr, _exeBuf, MAX_PATH);
    auto exeDir    = std::filesystem::path(_exeBuf).parent_path();
    g_dll          = (exeDir / "libhide_me.dll").string();
    g_configPath   = (exeDir / "hidme.cfg").string();
    g_logPath      = (exeDir / "hidme.log").string();
    log("INFO", "Payload   : " + g_dll, GREEN);
    log("INFO", "Audit log : " + g_logPath, GREEN);
    auditLog("START ", "lazoHider started");

    g_hMap = CreateFileMappingA(INVALID_HANDLE_VALUE, nullptr,
                                 PAGE_READWRITE, 0, sizeof(HideMeState), SHARED_MEM_NAME);
    if (!g_hMap) { log("ERR", "Failed to create shared memory.", RED); return 1; }

    loadConfig();

    g_hidden.push_back({ GetCurrentProcessId(), "hidme.exe" });

    if (ensureInjected()) {

        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 e{}; e.dwSize = sizeof(e);
            if (Process32First(snap, &e)) do {
                std::string nameLow = toLower(e.szExeFile);
                if (g_watchNames.count(nameLow)) {
                    bool already = false;
                    for (auto& h : g_hidden) if (h.pid == e.th32ProcessID) { already = true; break; }
                    if (!already) {
                        g_hidden.push_back({ e.th32ProcessID, e.szExeFile });
                        log("AUTO", "Auto-hiding " + std::string(e.szExeFile) +
                            " (PID " + std::to_string(e.th32ProcessID) + ")", YELLOW);
                    }
                }
            } while (Process32Next(snap, &e));
            CloseHandle(snap);
        }
        syncState();
        log("OK  ", "hidme is now hidden.", GREEN);
    }

    CloseHandle(CreateThread(nullptr, 0, watcherThread, nullptr, 0, nullptr));

    while (true) {
        setColor(FOREGROUND_GREEN);
        std::cout << "\n  -----------------------------------------------\n";
        setColor(BRIGHT);
        std::cout << "  [1] Hide process (all viewers)\n";
        std::cout << "  [2] Kill process\n";
        std::cout << "  [3] Show hidden processes\n";
        std::cout << "  [4] Unhide process\n";
        std::cout << "  [q] Exit\n";
        setColor(FOREGROUND_GREEN);
        std::cout << "  -----------------------------------------------\n";
        setColor(WHITE);
        std::cout << "\n  Choice: ";
        setColor(GREEN);
        std::string choice; std::cin >> choice;
        setColor(WHITE);

        if (choice == "1") {
            auto [pid, name] = pickProcess("Select process to hide:");
            if (!pid) continue;
            {
                std::lock_guard<std::mutex> lk(g_mutex);
                for (auto& h : g_hidden)
                    if (h.pid == pid) { log("INFO", "Already hidden.", YELLOW); goto next; }
            }
            if (!ensureInjected()) continue;
            {
                std::lock_guard<std::mutex> lk(g_mutex);
                g_hidden.push_back({ pid, name });
                if (name != "<unknown>") g_watchNames.insert(toLower(name));
                syncState();
                saveConfig();
                auditLog("HIDE  ", "PID " + std::to_string(pid) + " (" + name + ") hidden from all viewers");
                log("OK  ", "PID " + std::to_string(pid) + " (" + name + ") is now hidden.", GREEN);
            }
        }
        else if (choice == "2") {
            auto [pid, name] = pickProcess("Select process to kill:");
            if (!pid) continue;
            HANDLE hp = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
            if (!hp) { log("ERR", "Cannot open process (error " + std::to_string(GetLastError()) + ")", RED); continue; }
            if (TerminateProcess(hp, 1)) {
                auditLog("KILL  ", "PID " + std::to_string(pid) + " (" + name + ") terminated");
                log("OK  ", "Process " + std::to_string(pid) + " (" + name + ") terminated.", GREEN);
            } else {
                auditLog("KILL  ", "FAIL — PID " + std::to_string(pid) + " (" + name + ") err " +
                    std::to_string(GetLastError()));
                log("ERR", "TerminateProcess failed: " + std::to_string(GetLastError()), RED);
            }
            CloseHandle(hp);
            std::lock_guard<std::mutex> lk(g_mutex);
            for (auto it = g_hidden.begin(); it != g_hidden.end(); ++it)
                if (it->pid == pid) { g_hidden.erase(it); syncState(); break; }
        }
        else if (choice == "3") {
            std::lock_guard<std::mutex> lk(g_mutex);
            setColor(BRIGHT);
            std::cout << "\n  Hidden from all viewers:\n";
            setColor(FOREGROUND_GREEN);
            std::cout << "  +-----------+--------------------------+\n";
            std::cout << "  |    PID    |  Name                    |\n";
            std::cout << "  +-----------+--------------------------+\n";
            setColor(WHITE);
            if (g_hidden.empty()) {
                std::cout << "  |    (none)                          |\n";
            } else {
                for (auto& e : g_hidden) {
                    char row[64];
                    snprintf(row, sizeof(row), "  | %-9lu |  %-24s|", (unsigned long)e.pid, e.name.c_str());
                    std::cout << row << "\n";
                }
            }
            setColor(FOREGROUND_GREEN);
            std::cout << "  +-----------+--------------------------+\n";
            setColor(WHITE);
            if (!g_watchNames.empty()) {
                setColor(BRIGHT);
                std::cout << "\n  Watched names (auto-rehide on restart):\n";
                setColor(WHITE);
                for (auto& n : g_watchNames) std::cout << "    - " << n << "\n";
            }
        }
        else if (choice == "4") {
            {
                std::lock_guard<std::mutex> lk(g_mutex);
                if (g_hidden.empty()) { log("INFO", "Nothing is hidden.", YELLOW); continue; }
            }
            DWORD pid = readPid("PID to unhide: ");
            if (!pid) continue;
            std::lock_guard<std::mutex> lk(g_mutex);
            bool found = false;
            for (auto it = g_hidden.begin(); it != g_hidden.end(); ++it) {
                if (it->pid == pid) {
                    std::string name = it->name;
                    g_watchNames.erase(toLower(name));
                    g_hidden.erase(it);
                    syncState();
                    saveConfig();
                    auditLog("UNHIDE", "PID " + std::to_string(pid) + " (" + name + ") made visible");
                    log("OK  ", "PID " + std::to_string(pid) + " (" + name + ") is now visible.", GREEN);
                    found = true; break;
                }
            }
            if (!found) log("ERR", "PID " + std::to_string(pid) + " is not in the hidden list.", RED);
        }
        else if (choice == "q" || choice == "exit") { break; }
        else { log("ERR", "Invalid choice.", RED); }

        next:;
    }

    auditLog("STOP  ", "lazoHider exited");
    log("INFO", "Exiting. Hidden processes remain hidden until Task Manager restarts.", YELLOW);
    CloseHandle(g_hMap);
    return 0;
}
