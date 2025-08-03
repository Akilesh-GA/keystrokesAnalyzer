#include <windows.h>
#include <tlhelp32.h>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#include <algorithm>
#include <ctime>
#include <locale>
#include <codecvt>

using namespace std;

const string WHITELIST_FILE = "whitelist.txt";
const string BLACKLIST_FILE = "blacklist.txt";
const string LOG_FILE = "access_log.txt";

wstring to_wstring(const string& str) {
    return wstring(str.begin(), str.end());
}

vector<string> loadList(const string& filename) {
    vector<string> items;
    ifstream file(filename);
    string line;
    while (getline(file, line)) {
        if (!line.empty()) items.push_back(line);
    }
    return items;
}

void appendToFile(const string& filename, const string& entry) {
    ofstream file(filename, ios::app);
    file << entry << "\n";
}

void logEvent(const string& event) {
    ofstream log(LOG_FILE, ios::app);
    time_t now = time(0);
    tm ltm;
    localtime_s(&ltm, &now);  // Safe replacement for localtime

    log << "[" << 1900 + ltm.tm_year << "-"
        << 1 + ltm.tm_mon << "-"
        << ltm.tm_mday << " "
        << ltm.tm_hour << ":"
        << ltm.tm_min << ":"
        << ltm.tm_sec << "] "
        << event << "\n";
}

bool isInList(const vector<string>& list, const string& name) {
    for (const auto& item : list) {
        if (_stricmp(item.c_str(), name.c_str()) == 0)
            return true;
    }
    return false;
}

void terminateProcess(DWORD pid) {
    HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (hProc) {
        TerminateProcess(hProc, 1);
        CloseHandle(hProc);
    }
}

void monitorProcesses() {
    vector<string> whitelist = loadList(WHITELIST_FILE);
    vector<string> blacklist = loadList(BLACKLIST_FILE);

    MessageBoxW(NULL, L"Process Monitor GUI Started", L"Info", MB_OK | MB_ICONINFORMATION);

    while (true) {
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE) {
            Sleep(2000);
            continue;
        }

        PROCESSENTRY32W pe;
        pe.dwSize = sizeof(pe);

        if (Process32FirstW(snapshot, &pe)) {
            do {
                char exeNameA[MAX_PATH] = { 0 };
                WideCharToMultiByte(CP_ACP, 0, pe.szExeFile, -1, exeNameA, MAX_PATH, NULL, NULL);

                string exeStr = exeNameA;

                bool isForeground = false;
                bool hasVisibleWindow = false;

                HWND hwnd = GetTopWindow(NULL);
                while (hwnd) {
                    DWORD windowPID = 0;
                    GetWindowThreadProcessId(hwnd, &windowPID);

                    if (windowPID == pe.th32ProcessID) {
                        if (IsWindowVisible(hwnd)) {
                            hasVisibleWindow = true;
                            if (hwnd == GetForegroundWindow()) {
                                isForeground = true;
                            }
                            break;
                        }
                    }
                    hwnd = GetNextWindow(hwnd, GW_HWNDNEXT);
                }

                if (!(isForeground || hasVisibleWindow)) continue;

                if (isInList(whitelist, exeStr)) continue;

                if (isInList(blacklist, exeStr)) {
                    terminateProcess(pe.th32ProcessID);
                    logEvent("Blocked and killed: " + exeStr);
                    continue;
                }

                string msg = "SUSPICIOUS APPLICATION DETECTED\n"
                    "----------------------------------------\n"
                    "Application Name : " + exeStr + "\n"
                    "Process ID       : " + to_string(pe.th32ProcessID) + "\n"
                    "----------------------------------------\n"
                    "Do you want to allow this application?";
                wstring msgW = to_wstring(msg);
                int result = MessageBoxW(
                    NULL,
                    msgW.c_str(),
                    L"Process Monitor - Alert",
                    MB_YESNOCANCEL | MB_ICONWARNING | MB_TOPMOST
                );

                if (result == IDYES) {
                    whitelist.push_back(exeStr);
                    appendToFile(WHITELIST_FILE, exeStr);
                    logEvent("User allowed: " + exeStr);
                }
                else if (result == IDNO) {
                    blacklist.push_back(exeStr);
                    appendToFile(BLACKLIST_FILE, exeStr);
                    terminateProcess(pe.th32ProcessID);
                    logEvent("User blocked and killed: " + exeStr);
                }
                else if (result == IDCANCEL) {
                    logEvent("Monitoring stopped by user.");
                    CloseHandle(snapshot);
                    return;
                }

            } while (Process32NextW(snapshot, &pe));
        }

        CloseHandle(snapshot);
        Sleep(3000);
    }
}

int main() {
    monitorProcesses();
    return 0;
}
