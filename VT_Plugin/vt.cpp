#include "vt.h"

#include <set>


#include "AddressConfig.h"
#include <Psapi.h>
//#include "../hypervisor/common/driver_io_types.h"





struct VTData {
    uintptr_t Address;
    uint32_t AccessType; // 1 monitor read 2 monitor write
    uint32_t AccessSize; // Supported length: 1 2 4 8 0x1000
    char Description[64];
};

struct CallerInfo
{
    uint32_t Pid;
    uint32_t Tid;
    uintptr_t Base;
    uint32_t Size;
    uintptr_t Caller;
    char ModName[MAX_PATH];
    char ModPath[MAX_PATH];
    uint64_t count;
};

struct ModuleInfo
{
    uintptr_t Base;
    uint32_t Size;
    char Name[MAX_PATH];
    char Path[MAX_PATH];
};

class WhiteModuleManager
{
	std::vector<std::string> WhiteModuleList;
	std::vector<ModuleInfo> WhiteModuleInfoList;

public:
	WhiteModuleManager() { 
        WhiteModuleList.push_back("fps_scan_system.dll");
        WhiteModuleList.push_back("KERNEL32.DLL");
        WhiteModuleList.push_back("VALORANT-Win64-Shipping.exe");
        WhiteModuleList.push_back("ntdll.dll");
        WhiteModuleList.push_back("d3d11.dll");
        WhiteModuleList.push_back("user32.dll");
        WhiteModuleList.push_back("CoreMessaging.dll");
        WhiteModuleList.push_back("ACE-GDP64.dll");
        WhiteModuleList.push_back("ACE_TDI_Valorant.dll");
        WhiteModuleList.push_back("ACE-PBC-GAME64.dll");


        for (int i = 0; i < WhiteModuleList.size(); i++) {
            auto white_mod_name = WhiteModuleList.at(i);
            HMODULE mod = GetModuleHandleA(white_mod_name.c_str());
            if ((uintptr_t)mod) {
                ModuleInfo tmp;
                memset(&tmp, 0, sizeof(tmp));
                tmp.Base = (uintptr_t)mod;
                MODULEINFO mi;
                if (GetModuleInformation(GetCurrentProcess(), (HMODULE)mod, &mi, sizeof(MODULEINFO))) {
                    tmp.Size = mi.SizeOfImage;
                    GetModuleBaseNameA(GetCurrentProcess(), (HMODULE)mod, tmp.Name, MAX_PATH);
                    GetModuleFileNameExA(GetCurrentProcess(), (HMODULE)mod, tmp.Path, MAX_PATH);
                    WhiteModuleInfoList.push_back(tmp);
                }
            }
        }
    }
	~WhiteModuleManager() { }
	ModuleInfo operator[](int index) { return WhiteModuleInfoList[index]; }

	unsigned int get_count() { return WhiteModuleInfoList.size(); }
}g_white_module_manager;


void LogResultSuspiciousModule(int32_t pid, HMODULE hModule);

VT::VT() {
    status = false;
    ept_logs_count = 0;
    GamePid = 0;
    GameBase = 0;
    memset(ept_logs, 0, sizeof(ept_logs));
    memset(ept_handle, 0, sizeof(ept_handle));
    memset(scan_info, 0, sizeof(scan_info));
}

VT::~VT() {}

bool VT::Init(int customPid) {
    // 1. Store the Target PID
    if (customPid != 0) {
        GamePid = customPid;
    } else {
        GamePid = GetCurrentProcessId();
    }
    printf("[*] VT Init initialized with Target PID: %d\n", GamePid);

    // Call global initialization
    // int vt_status = vt_Initialization();
    bool vt_status = !AddressConfig::InitDriver();
    if (vt_status) {
        printf("VT Init Failed (AddressConfig::InitDriver returned false)\n");
        return false;
    }
    printf("VT Init Success\n");

    status = true;
    return true;
}

uint32_t g_global_val[2] = { 0x11223344, 0x55667788 };
bool VT::StartScan() {
    if (!status)
        return false;

    // GamePid is already set in Init()
    HANDLE hGame = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, GamePid);
    if (hGame) {
        HMODULE hMod = NULL;
        DWORD cbNeeded;
        if (EnumProcessModules(hGame, &hMod, sizeof(hMod), &cbNeeded)) {
            GameBase = (uintptr_t)hMod;
        }
        CloseHandle(hGame);
    } else {
        // Fallback for self-test
        GameBase = (uintptr_t)GetModuleHandleA(0);
    }

    printf("GameBase:%p\n", GameBase);
    printf("GamePid:%d\n", GamePid);


    int vt_config_read_count = 0;
    std::string vt_config_str = "";

    AddressConfig::AddressConfigItem HeaderItem;
    HeaderItem.SetModuleBase(GameBase, "PEHeader");
    // HeaderItem.AddSubOffset(0x0);
    HeaderItem.SetAccessType(EPT_BREAKPOINT_TYPE::EptBreakpointTypeRead);
    HeaderItem.SetAccessSize(EPT_BREAKPOINT_SIZE::EptBreakpointSizeQword);
    HeaderItem.SetDescriptor("EXE PeHeader");
    HeaderItem.Show();
    AddressConfig::AddAddressConfigItem(HeaderItem);

    // [New] Monitor LocalPlayer using Fixed Offset (RVA)
    AddressConfig::AddressConfigItem PlayerItem;
    PlayerItem.SetModuleBase(GameBase, "CheatTarget.exe");
    PlayerItem.AddSubOffset(0x21A70); // Offset from CheatTarget Output
    PlayerItem.SetAccessType(EPT_BREAKPOINT_TYPE::EptBreakpointTypeRead);
    PlayerItem.SetAccessSize(EPT_BREAKPOINT_SIZE::EptBreakpointSizeQword); 
    // Note: Health is int (4 bytes), but QWORD covers it. Or use 4 bytes?
    // User struct: float x,y,z; int health; 
    // If we monitor Base, we monitor 'x'. 
    // If we want to monitor generic access to the start of struct:
    PlayerItem.SetDescriptor("LocalPlayer_Entity");
    PlayerItem.Show();
    AddressConfig::AddAddressConfigItem(PlayerItem);

    /*
    AddressConfig::AddressConfigItem VarItem;
    // ...
    */


    printf("Update target address\n");
    AddressConfig::TargetPid = GamePid;
    AddressConfig::hTargetProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, GamePid);
    Sleep(1000);
    AddressConfig::Run();

    return true;
}



// Manually defining IOCTL to avoid include issues
#define FILE_DEVICE_VVMM    38775ul
#define IOCTL_READ_MEMORY CTL_CODE(FILE_DEVICE_VVMM, 3450, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

typedef struct _READ_MEMORY_REQUEST {
    ULONG_PTR ProcessId;
    ULONG_PTR TargetAddress;
    ULONG Size;
} READ_MEMORY_REQUEST, *PREAD_MEMORY_REQUEST;

std::vector<HANDLE> blackpid;

namespace DumpUtils {
    // Helper: Dump memory using VT Driver (IOCTL)
    std::string DumpMemoryVT(DWORD pid, uintptr_t address) {
        if (AddressConfig::hDriver == INVALID_HANDLE_VALUE) return "";

        // Default to finding region
        uintptr_t base = address;
        SIZE_T size = 0x1000; // Default 4KB

        // Try to query region info if User Mode
        if (address < 0x7FFFFFFFFFFF) {
             HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
             if (hProc) {
                 MEMORY_BASIC_INFORMATION mbi = { 0 };
                 if (VirtualQueryEx(hProc, (LPCVOID)address, &mbi, sizeof(mbi))) {
                     base = (uintptr_t)mbi.AllocationBase; // Use AllocationBase to get full shellcode? Or BaseAddress?
                     // Paper says "contiguous memory region". Often AllocationBase is best for Shellcode.
                     // But BaseAddress is safer for Module sections.
                     base = (uintptr_t)mbi.BaseAddress;
                     size = mbi.RegionSize;
                 }
                 CloseHandle(hProc);
             }
        } else {
             // Kernel Mode: Dump fixed 4KB around the IP
             base = address & ~0xFFF; // Align to page
             size = 0x1000;
        }

        // Limit size to sane value (e.g. 1MB) to prevent huge dumps
        if (size > 1024 * 1024) size = 1024 * 1024;
        if (size == 0) size = 0x1000;

        // Perform IOCTL Read
        std::vector<BYTE> buffer(size);
        READ_MEMORY_REQUEST req = { 0 };
        req.ProcessId = pid;
        req.TargetAddress = base;
        req.Size = (ULONG)size;

        DWORD bytesReturned = 0;
        if (DeviceIoControl(AddressConfig::hDriver, IOCTL_READ_MEMORY, &req, sizeof(req), buffer.data(), (DWORD)size, &bytesReturned, NULL)) {
             // Save to file
             char filename[MAX_PATH];
             sprintf_s(filename, "dump_%d_%p.bin", GetTickCount(), (void*)base);
             
             // Get full path (current dir)
             char fullPath[MAX_PATH];
             if (GetFullPathNameA(filename, MAX_PATH, fullPath, NULL)) {
                 FILE* fp = NULL;
                 fopen_s(&fp, fullPath, "wb");
                 if (fp) {
                     fwrite(buffer.data(), 1, bytesReturned, fp);
                     fclose(fp);
                     printf("[+] Dumped %d bytes to %s\n", bytesReturned, fullPath);
                     return std::string(fullPath);
                 }
             }
        } else {
            printf("[-] IOCTL_READ_MEMORY failed: %d\n", GetLastError());
        }
        return "";
    }
}

namespace LogUtils {
    void LogTrapJson(DWORD pid, uintptr_t rip, uintptr_t target, const char* accessType, std::string dumpPath, std::string desc, ULONG cpl) {
        // Append raw JSON line to agent_input.json
        FILE* fp = NULL;
        fopen_s(&fp, "agent_input.json", "a"); // Append mode
        if (fp) {
            // Simple JSON construction
            // escape backslashes in path
            std::string escapedPath = "";
            for (char c : dumpPath) {
                if (c == '\\') escapedPath += "\\\\";
                else escapedPath += c;
            }

            fprintf(fp, "{\"pid\": %d, \"rip\": \"%p\", \"cpl\": %d, \"target\": \"%p\", \"access_type\": \"%s\", \"dump_path\": \"%s\", \"description\": \"%s\", \"timestamp\": %d}\n",
                pid, (void*)rip, cpl, (void*)target, accessType, escapedPath.c_str(), desc.c_str(), GetTickCount());
            fclose(fp);
        }
    }
}

bool VT::SaveScanResult() {
    if (!status)
        return false;

    // printf("monitor result\n");
    // printf("[DEBUG] AddressConfigVector Size: %llu\n", AddressConfig::AddressConfigVector.size());

    for (auto& AddressConfigItem : AddressConfig::AddressConfigVector) {
        std::string& Desc = AddressConfigItem.Descriptor;
        // printf("[DEBUG] Checking Item: %s. EptLogVector Size: %llu\n", Desc.c_str(), AddressConfigItem.EptLogVector.size());

        for (size_t logIdx = 0; logIdx < AddressConfigItem.EptLogVector.size(); logIdx++) {
            PEPT_BREAKPOINT_LOG EptLog = AddressConfigItem.EptLogVector[logIdx];
            if (EptLog && EptLog->Header.BreakpointType == EptBreakpointTypeRead) {
                PEBLE_BASIC pElement = NULL;
                uintptr_t ept_scan_address = EptLog->Header.Address;
                
                // [DEBUG LOGGING]
                // [DEBUG LOGGING]
                
                // printf("[DEBUG] Log Header: Pid=%llu (GamePid=%d), Addr=%p, Count=%d, Type=%d\n", 
                //     EptLog->Header.ProcessId, GamePid, (void*)EptLog->Header.Address, 
                //     EptLog->Header.NumberOfElements, EptLog->Header.BreakpointType);
                

                if (AddressConfigItem.ElementHitCounts.size() < EptLog->Header.NumberOfElements) {
                    AddressConfigItem.ElementHitCounts.resize(EptLog->Header.NumberOfElements, 0);
                }

                for (int index = 0; index < EptLog->Header.NumberOfElements; index++) {
                    pElement = &EptLog->u.Basic.Elements[index];

                    if (AddressConfigItem.ElementHitCounts[index] == pElement->HitCount) continue;
                    AddressConfigItem.ElementHitCounts[index] = pElement->HitCount;
                    
                    // [DEBUG LOGGING]
                    // [DEBUG LOGGING]
                    
                    // printf("[DEBUG] Element[%d]: TriggerAddr=%p, HitCount=%d\n", 
                    //     index, (void*)pElement->TriggerAddress, pElement->HitCount);
                    

                    // Validate Process ID from Log Header
                    if (EptLog->Header.ProcessId != GamePid) {
                         // printf("[DEBUG] Skip: Log PID mismatch (Log: %llu, Target: %d)\n", EptLog->Header.ProcessId, GamePid);
                         continue;
                    }
                         
                    // TriggerAddress is usually RIP (Instruction Pointer)
                    uintptr_t AccessAddress = pElement->TriggerAddress;
                    if (AccessAddress > 0x7fffffffffff) { 
                        printf("[DEBUG] Skip: Invalid Address %p\n", AccessAddress);
                        continue;
                    }
                    
                    bool IsWhite = false;

                        
                        for (int k = 0; k < g_white_module_manager.get_count(); k++) {
                            auto white_module_item = g_white_module_manager[k];
                            if (AccessAddress >= white_module_item.Base && AccessAddress <= (white_module_item.Base + white_module_item.Size)) {
                                IsWhite = true;
                                break;
                            }
                        }


                        if (IsWhite)
                            continue;


                        CallerInfo tmp;
                        memset(&tmp, 0, sizeof(tmp));
                        tmp.Caller = AccessAddress;
                        HMODULE hModule = NULL;
                        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCSTR)AccessAddress, &hModule)) {
                            tmp.Base = (uintptr_t)hModule;
                            tmp.Pid = (DWORD)EptLog->Header.ProcessId;
                            tmp.Tid = 0; // TID not available in Basic Log
                            MODULEINFO mi;
                            memset(&mi, 0, sizeof(mi));
                            GetModuleInformation(GetCurrentProcess(), hModule, &mi, sizeof(MODULEINFO));
                            tmp.Size = mi.SizeOfImage;
                            GetModuleBaseNameA(GetCurrentProcess(), hModule, tmp.ModName, MAX_PATH);
                            GetModuleFileNameExA(GetCurrentProcess(), hModule, tmp.ModPath, MAX_PATH);
                        }

                        uint32_t access_offset = pElement->TriggerAddress & 0xFFFF;
                        if (GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCTSTR)pElement->TriggerAddress, &hModule)) {
                            access_offset = (uintptr_t)pElement->TriggerAddress - (uintptr_t)hModule;
                        }


                        printf("EPT-Read:\n"
                            "descriptor:%s\n"
                            "monitor_address:%p\n"
                            "access_pid:%lld\n" // Use Header PID
                            "access_tid:%d\n"   // No Element TID
                            "access_address:%p\n"
                            "access_offset:%X\n"
                            "hit_count:%d\n"  // Added HitCount
                            "access_path:%s\n\n"
                            , Desc.c_str(),
                            EptLog->Header.BreakpointSize == EptBreakpointSizePage ? 0 : ept_scan_address, // Removed GuestLinearAddress
                            EptLog->Header.ProcessId, 0, pElement->TriggerAddress, access_offset, pElement->HitCount, tmp.ModPath);


                        if (hModule == NULL) {
                            hModule = (HMODULE)((uint64_t)pElement->TriggerAddress - access_offset);
                            // [New] Dump Unknown Code Region
                            std::string dumpPath = DumpUtils::DumpMemoryVT((DWORD)EptLog->Header.ProcessId, pElement->TriggerAddress);
                            LogUtils::LogTrapJson((DWORD)EptLog->Header.ProcessId, pElement->TriggerAddress, ept_scan_address, "READ", dumpPath, Desc, pElement->Cpl);
                        }
                        LogResultSuspiciousModule(EptLog->Header.ProcessId, hModule); // Use Header PID
                        

                        /*
                        else {
                            // Dead code or invalid logic removed
                        }
                        */
                }
            }

            /*
            if (EptLog && EptLog->Header.BreakpointType == EptBreakpointTypeWrite) {
                PEBLE_GENERAL_REGISTER_CONTEXT pElement = NULL;
                uintptr_t ept_scan_address = EptLog->Header.Address;
                for (int index = 0; index < EptLog->Header.NumberOfElements; index++) {
                    pElement = &EptLog->u.GeneralRegisterContext.Elements[index];
                    if (pElement->Pid != GetCurrentProcessId()) {
                        uint32_t AccessHash = pElement->TriggerAddress & 0xFFFF;
                        CHAR ProcessPath[MAX_PATH];
                        HANDLE Process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pElement->Pid);
                        HMODULE hModule = NULL;
                        if (Process) {
                            GetModuleFileNameExA(Process, NULL, ProcessPath, MAX_PATH);

                            if (GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                                  (LPCTSTR)pElement->TriggerAddress, &hModule)) {
                                AccessHash = (uintptr_t)pElement->TriggerAddress - (uintptr_t)hModule;
                            }

                            CloseHandle(Process);
                        }

                        for (int i = 0; i < pElement->CurrentTimeIndex; i++) {
                            printf("3|process|descriptor|%s|%s|protect_address|%p|game_pid|%d|"
                                           "access_address|%p|%X|access_pid|%d|access_tid|%d|access_"
                                           "path|%s|%lld|\n",
                                           Desc.c_str(), OffsetPath.c_str(),
                                           EptLog->Header.BreakpointSize == EptBreakpointSizePage ? pElement->GuestLinearAddress : ept_scan_address,
                                           GetCurrentProcessId(), pElement->TriggerAddress, AccessHash, pElement->Pid, pElement->Tid, ProcessPath,
                                           pElement->CurrentTime[i]);
                        }

                        if (hModule == NULL) {
                            hModule = (HMODULE)((uint64_t)pElement->TriggerAddress - AccessHash);
                        }
                        LogResultSuspiciousModule(pElement->Pid, hModule);

                    } else {
                        uintptr_t AccessAddress = pElement->TriggerAddress;
                        bool IsWhite = false;


                        int ModuleCount = WhiteModuleInfoList->GetModuleCount();
                        for (int k = 0; k < ModuleCount; k++) {
                            auto white_mod = WhiteModuleInfoList->GetModule(k);
                            if (AccessAddress >= white_mod.Base && AccessAddress <= (white_mod.Base + white_mod.Size)) {
                                IsWhite = true;
                                break;
                            }
                        }
                        // if (EptLog->Header.BreakpointType == EptBreakpointTypeExecute) {
                        // 	IsWhite = false;
                        // 	for (int k = 0; k < ModuleCount; k++)
                        // 	{
                        // 		auto white_mod = WhiteModuleInfoList->GetModule(k);
                        // 		if (pElement->Registers.Rax >= white_mod.Base &&
                        // pElement->Registers.Rax <= (white_mod.Base + white_mod.Size)) {
                        // 			printf("white rax %p\n",
                        // pElement->Registers.Rax); 			IsWhite = true;
                        // break;
                        // 		}
                        // 	}
                        // }
                        if (!IsWhite) {
                            CallerInfo tmp;
                            memset(&tmp, 0, sizeof(tmp));
                            tmp.Caller = AccessAddress;
                            HMODULE hModule = NULL;
                            if (GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                                  (LPCTSTR)AccessAddress, &hModule)) {
                                tmp.Base = (uintptr_t)hModule;
                                tmp.Pid = GetCurrentProcessId();
                                tmp.Tid = GetCurrentThreadId();
                                MODULEINFO mi;
                                memset(&mi, 0, sizeof(mi));
                                GetModuleInformation(GetCurrentProcess(), hModule, &mi, sizeof(MODULEINFO));
                                tmp.Size = mi.SizeOfImage;
                                GetModuleBaseNameA(GetCurrentProcess(), hModule, tmp.ModName, MAX_PATH);
                                GetModuleFileNameExA(GetCurrentProcess(), hModule, tmp.ModPath, MAX_PATH);
                            }

                            uint32_t AccessHash = pElement->TriggerAddress & 0xFFFF;

                            if (GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                                  (LPCTSTR)pElement->TriggerAddress, &hModule)) {
                                AccessHash = (uintptr_t)pElement->TriggerAddress - (uintptr_t)hModule;
                            }

                            for (int i = 0; i < pElement->CurrentTimeIndex; i++) {
                                printf("3|process|descriptor|%s|%s|protect_address|%p|game_pid|%d|"
                                               "access_address|%p|%X|access_pid|%d|access_tid|%d|access_"
                                               "path|%s|%lld|\n",
                                               Desc.c_str(), OffsetPath.c_str(),
                                               EptLog->Header.BreakpointSize == EptBreakpointSizePage ? pElement->GuestLinearAddress : ept_scan_address,
                                               GamePid, pElement->TriggerAddress, AccessHash, pElement->Pid, pElement->Tid, tmp.ModPath,
                                               pElement->CurrentTime[i]);

                            }

                            if (hModule == NULL) {
                                hModule = (HMODULE)((uint64_t)pElement->TriggerAddress - AccessHash);
                            }
                            LogResultSuspiciousModule(pElement->Pid, hModule);
                        }
                    }
                }
            }
            if (EptLog && EptLog->Header.BreakpointType == EptBreakpointTypeExecute) {
                PEBLE_GENERAL_REGISTER_CONTEXT pElement = NULL;
                uintptr_t ept_scan_address = EptLog->Header.Address;
                for (int index = 0; index < EptLog->Header.NumberOfElements; index++) {
                    pElement = &EptLog->u.GeneralRegisterContext.Elements[index];

                     // Validate Process ID from Log Header
                    if (EptLog->Header.ProcessId != GamePid) {
                         // printf("[DEBUG] Skip: Log PID mismatch (Log: %llu, Target: %d)\n", EptLog->Header.ProcessId, GamePid);
                         continue;
                    }

                    // TriggerAddress is usually RIP (Instruction Pointer)
                    uintptr_t AccessAddress = pElement->TriggerAddress;
                    if (AccessAddress > 0x7fffffffffff) { 
                        printf("[DEBUG] Skip: Invalid Address %p\n", AccessAddress);
                        continue;
                    }

                    bool IsWhite = false;
                    int ModuleCount = WhiteModuleInfoList->GetModuleCount();
                    // Basic check: if RIP matches SourceAddress (function start?)
                    if (pElement->Registers.Rax == AddressConfigItem.SourceAddress) {
                        IsWhite = true;
                    }

                     if (!IsWhite) {
                            CallerInfo tmp;
                            memset(&tmp, 0, sizeof(tmp));
                            tmp.Caller = AccessAddress;
                            HMODULE hModule = NULL;
                            if (GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                                  (LPCTSTR)AccessAddress, &hModule)) {
                                tmp.Base = (uintptr_t)hModule;
                                tmp.Pid = (DWORD)EptLog->Header.ProcessId;
                                tmp.Tid = 0;
                                MODULEINFO mi;
                                memset(&mi, 0, sizeof(mi));
                                GetModuleInformation(GetCurrentProcess(), hModule, &mi, sizeof(MODULEINFO));
                                tmp.Size = mi.SizeOfImage;
                                GetModuleBaseNameA(GetCurrentProcess(), hModule, tmp.ModName, MAX_PATH);
                                GetModuleFileNameExA(GetCurrentProcess(), hModule, tmp.ModPath, MAX_PATH);
                            }

                            uint32_t AccessHash = pElement->TriggerAddress & 0xFFFF;
 
                            if (GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                                  (LPCTSTR)pElement->TriggerAddress, &hModule)) {
                                AccessHash = (uintptr_t)pElement->TriggerAddress - (uintptr_t)hModule;
                            }
#ifdef DUMP_HACK
                            // MemoryRegion mr(pElement->Pid, pElement->TriggerAddress); // Pid removed
                            // DumpMemoryRegion.insert(mr);
#endif

                            for (int i = 0; i < pElement->CurrentTimeIndex; i++) {
                                printf("3|process|descriptor|%s|%s|protect_address|%p|game_pid|%d|"
                                               "access_address|%p|%X|access_pid|%lld|access_tid|%d|access_"
                                               "path|%s|%lld|rax|%llX\n",
                                               Desc.c_str(), OffsetPath.c_str(),
                                               EptLog->Header.BreakpointSize == EptBreakpointSizePage ? 0 : ept_scan_address,
                                               GamePid, pElement->TriggerAddress, AccessHash, EptLog->Header.ProcessId, 0, tmp.ModPath,
                                               pElement->CurrentTime[i], pElement->Registers.Rax);
                            }

                            if (hModule == NULL) {
                                hModule = (HMODULE)((uint64_t)pElement->TriggerAddress - AccessHash);
                            }
                            LogResultSuspiciousModule(EptLog->Header.ProcessId, hModule);
                        }
                    }
                }
            }
        
            */
        }
        
    }
}

void VT::StopRead() {
    if (!status)
        return;
    AddressConfig::StopRead();
}
bool VT::EndScan() {
    if (!status)
        return false;
    printf("End address monitoring\n");
    AddressConfig::Stop();

    // vt_termination();
    AddressConfig::UnloadDriver();

    return true;
}



/*
BOOL CheckPEHeader(int32_t pid, HMODULE hModule) {
    IMAGE_DOS_HEADER dos_header = { 0 };
    if (fps_nt->kernel_readprocessmemory(pid, reinterpret_cast<PVOID>(hModule),
        &dos_header, sizeof(dos_header))) {
        if (dos_header.e_magic == IMAGE_DOS_SIGNATURE) {
            return TRUE;
        }
    }
    return FALSE;
}

int32_t GetAnonymousModuleSize(int32_t pid, HMODULE hModule) {
    IMAGE_DOS_HEADER dos_header = { 0 };
    if (fps_nt->kernel_readprocessmemory(pid, reinterpret_cast<PVOID>(hModule),
        &dos_header, sizeof(dos_header))) {
        IMAGE_NT_HEADERS nt_header = { 0 };
        if (fps_nt->kernel_readprocessmemory(
            pid,
            reinterpret_cast<PVOID>((uint64_t)hModule + dos_header.e_lfanew),
            &nt_header, sizeof(nt_header))) {
            return (int32_t)(nt_header.OptionalHeader.SizeOfImage);
        }
    }
}
*/

void LogResultSuspiciousModule(int32_t pid, HMODULE hModule) {


    std::string szProcessName;
    char szModulePath[MAX_PATH] = { 0 };
    MODULEINFO module_info = { 0 };
    int32_t module_size = 0;

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (hProcess == NULL) {
        // Something is wrong...
        hProcess = GetCurrentProcess();
        printf("OpenProcess failed, pid: %d. Current hProcess == GetCurrentProcess().\n", pid);
    }

    if ((uint64_t)hModule < (uint64_t)0x7FFFFFFFFFFF) {
        GetModuleFileNameExA(hProcess, hModule, szModulePath, MAX_PATH);
        szProcessName = szModulePath;
        if (szProcessName.rfind("\\") != std::string::npos) {
            szProcessName = szProcessName.substr(szProcessName.rfind("\\") + 1);
        }
        else {
            szProcessName = "NULL.exe";
        }
    }
    else {
        GetDeviceDriverBaseNameA((LPVOID)hModule, (LPSTR)szModulePath, MAX_PATH);
        szProcessName = szModulePath;

        if (szProcessName == "") {
            szProcessName = "NULL.exe";
        }
    }

    if (GetModuleInformation(hProcess, hModule, &module_info,
        sizeof(module_info))) {
        // GetModuleInformation gets module size
        module_size = module_info.SizeOfImage;
    }
    //else {
    //    if (module_size == 0) {
    //        // If PE header exists, get SizeOfImage directly
    //        if (CheckPEHeader(pid, hModule)) {
    //            module_size = GetAnonymousModuleSize(pid, hModule);
    //        }
    //        else {
    //            // dll erases PE header, cannot get module size directly
    //            // Iterate module memory to find max address, calculate size, might be inaccurate
    //            MEMORY_BASIC_INFORMATION mbi = { 0 };
    //            uintptr_t addr = (uintptr_t)hModule;
    //            while (VirtualQueryEx(hProcess, (LPCVOID)addr, &mbi, sizeof(mbi))) {
    //                if (mbi.State == MEM_COMMIT &&
    //                    (mbi.Type == MEM_IMAGE || mbi.Type == MEM_PRIVATE)) {
    //                    module_size = (uint64_t)mbi.BaseAddress + mbi.RegionSize -
    //                        (uint64_t)hModule;
    //                }
    //                if (mbi.State == MEM_FREE) break;

    //                addr = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
    //            }
    //        }
    //    }
    //}

    printf(
        "1|sus_module|pid|%d|module_name|%s|module_range|%p|%p|module_size|%"
        "d\n",
        pid, szProcessName.c_str(), (uintptr_t)hModule,
        (uintptr_t)((uint64_t)hModule + module_size), module_size);
    
}