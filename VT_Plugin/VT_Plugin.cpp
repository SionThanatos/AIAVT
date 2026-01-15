#include <iostream>
#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <conio.h>

#include "resource.h"
#include "vt.h"
#include "utils/service.h"

DWORD GetProcessIdByName(const std::wstring& processName) {
    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

    if (hSnapshot == INVALID_HANDLE_VALUE) return 0;

    if (Process32FirstW(hSnapshot, &pe32)) {
        do {
            if (processName == pe32.szExeFile) {
                CloseHandle(hSnapshot);
                return pe32.th32ProcessID;
            }
        } while (Process32NextW(hSnapshot, &pe32));
    }

    CloseHandle(hSnapshot);
    return 0;
}

int main()
{
    // 1. Extract Driver from Resource
    // Use FindResourceW to match potentially UNICODE macro expansion
    HRSRC hResource = FindResourceW(NULL, MAKEINTRESOURCEW(IDR_SYS1), L"SYS");
    if (!hResource) {
        printf("[-] FindResource failed. Error: %d\n", GetLastError());
        return -1;
    }
    HGLOBAL hLoadedResource = LoadResource(NULL, hResource);
    if (!hLoadedResource) return -1;
    LPVOID pData = LockResource(hLoadedResource);
    DWORD dwSize = SizeofResource(NULL, hResource);

    // 2. Prepare Driver Path in Temp (WinAPI style, no std::filesystem)
    char tempPath[MAX_PATH];
    GetTempPathA(MAX_PATH, tempPath);
    
    std::string driverFolder = std::string(tempPath) + std::to_string(GetTickCount());
    std::string driverPath = driverFolder + "\\SafeShell";

    if (!CreateDirectoryA(driverFolder.c_str(), NULL)) {
        printf("[-] CreateDirectory failed: %s\n", driverFolder.c_str());
        // Continue if it exists? or return. Assuming unique enough.
    }
    printf("[+] Created Temp Directory: %s\n", driverFolder.c_str());

    // Write Driver File
    HANDLE hFile = CreateFileA(driverPath.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        printf("[-] CreateFile failed: %s\n", driverPath.c_str());
        return -1;
    }
    DWORD bytesWritten;
    WriteFile(hFile, pData, dwSize, &bytesWritten, NULL);
    CloseHandle(hFile);

    // 3. Load Driver
    auto ret = Utils::service::RegisterAndStart(driverPath);
    if (!ret) { printf("[-] Load VT Driver failed\n"); }
    else { printf("[+] Driver Loaded Successfully\n"); }

    // 4. Find Target Process
    DWORD targetPid = 0;
    while (targetPid == 0) {
        printf("Waiting for 'CheatTarget.exe'...\n");
        targetPid = GetProcessIdByName(L"CheatTarget.exe");
        Sleep(1000);
    }
    printf("[+] Found Target PID: %d\n", targetPid);

    // 5. Start VT Monitoring
    VT fps_vt;
    if (fps_vt.Init(targetPid)) { // Check Init return
        fps_vt.StartScan();

        printf("\n=== VT_Plugin Loader (Defender) ===\n");
        printf("[*] Monitoring Active on PID: %d.\n", targetPid);
        printf("[*] Press any key to stop monitoring and unload driver...\n\n");

    // Polling Loop for Real-time Logs
    while (!_kbhit()) {
        fps_vt.SaveScanResult();
        Sleep(1000); // Check every 1 second to avoid excessive spam
    }
    _getch(); // Consume the key press

    // 6. Cleanup
    fps_vt.EndScan();
    }

    Utils::service::StopAndRemove(driverPath);
    DeleteFileA(driverPath.c_str());
    RemoveDirectoryA(driverFolder.c_str());

    return 0;
}
