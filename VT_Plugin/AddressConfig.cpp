#include "AddressConfig.h"
#include "memory.h"
#include "vt.h"
#include <iostream>
#include <windows.h>
#include <devioctl.h> // Required for CTL_CODE

// === Manual Definitions to avoid header conflicts ===

#define VVMM_DRIVER_NAME_W          L"vivienne"
#define VVMM_LOCALDEVICE_PATH_W     (L"\\\\.\\" VVMM_DRIVER_NAME_W)
#define FILE_DEVICE_VVMM    38775ul

#define IOCTL_SET_EPT_BREAKPOINT                \
    CTL_CODE(                                   \
        FILE_DEVICE_VVMM,                       \
        3420,                                   \
        METHOD_BUFFERED,                        \
        FILE_READ_ACCESS | FILE_WRITE_ACCESS)

typedef struct _SET_EPT_BREAKPOINT_REQUEST {
    ULONG_PTR ProcessId;
    ULONG_PTR Address;
    EPT_BREAKPOINT_TYPE BreakpointType;
    EPT_BREAKPOINT_SIZE BreakpointSize;
    EPT_BREAKPOINT_LOG_TYPE LogType;
    SIZE_T LogSize;
    BOOLEAN MakePageResident;
    X64_REGISTER RegisterKey;
} SET_EPT_BREAKPOINT_REQUEST, *PSET_EPT_BREAKPOINT_REQUEST;

typedef struct _SET_EPT_BREAKPOINT_REPLY {
    HANDLE Handle;
    PEPT_BREAKPOINT_LOG Log;
} SET_EPT_BREAKPOINT_REPLY, *PSET_EPT_BREAKPOINT_REPLY;

// ===============================================

HANDLE tmpThread;
HANDLE hThread;
bool StopUpdate = false;
using namespace AddressConfig;
std::map<uintptr_t, bool> AdressEptStatus;
std::vector<AddressConfig::AddressConfigItem> AddressConfig::AddressConfigVector;
int AddressConfig::TargetPid = 0;
HANDLE AddressConfig::hTargetProcess = 0;

namespace AddressConfig {
    // Global Driver Handle
    HANDLE hDriver = INVALID_HANDLE_VALUE;

    bool InitDriver() {
        if (hDriver != INVALID_HANDLE_VALUE) return true;
        
        hDriver = CreateFileW(VVMM_LOCALDEVICE_PATH_W,
            GENERIC_READ | GENERIC_WRITE,
            0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

        if (hDriver == INVALID_HANDLE_VALUE) {
            printf("[-] Failed to open device handle: %d\n", GetLastError());
            return false;
        }
        printf("[+] Driver Initialized. Handle: %p\n", hDriver);
        return true;
    }

    void UnloadDriver() {
        if (hDriver != INVALID_HANDLE_VALUE) {
            CloseHandle(hDriver);
            hDriver = INVALID_HANDLE_VALUE;
            printf("[+] Driver Handle Closed.\n");
        }
    }

    // Helper to set breakpoint manually with custom LogSize
    HANDLE ManualSetEptBreakpoint(int pid, uintptr_t address, EPT_BREAKPOINT_TYPE breakpoint_type, EPT_BREAKPOINT_SIZE breakpoint_size, PEPT_BREAKPOINT_LOG* pLog) {
        if (hDriver == INVALID_HANDLE_VALUE) {
            printf("[-] Driver not initialized!\n");
            return NULL;
        }

        SET_EPT_BREAKPOINT_REQUEST Request = { 0 };
        Request.ProcessId = pid;
        Request.Address = address;
        Request.BreakpointType = breakpoint_type;
        Request.BreakpointSize = breakpoint_size;
        Request.LogType = EptBreakpointLogTypeBasic;
        Request.LogSize = 0x10000; // 64KB log size
        Request.MakePageResident = TRUE;
        
        SET_EPT_BREAKPOINT_REPLY Reply = { 0 };
        DWORD BytesReturned = 0;

        if (!DeviceIoControl(hDriver, IOCTL_SET_EPT_BREAKPOINT,
            &Request, sizeof(Request),
            &Reply, sizeof(Reply),
            &BytesReturned, NULL)) {
            printf("[-] ManualSetEptBreakpoint failed: %d\n", GetLastError());
            return NULL;
        }

        *pLog = Reply.Log;
        return Reply.Handle;
    }

    #define IOCTL_CLEAR_EPT_BREAKPOINT              \
        CTL_CODE(                                   \
            FILE_DEVICE_VVMM,                       \
            3422,                                   \
            METHOD_BUFFERED,                        \
            FILE_READ_ACCESS | FILE_WRITE_ACCESS)

    typedef struct _CLEAR_EPT_BREAKPOINT_REQUEST {
        HANDLE Handle;
    } CLEAR_EPT_BREAKPOINT_REQUEST, *PCLEAR_EPT_BREAKPOINT_REQUEST;

    BOOL ManualClearEptBreakpoint(HANDLE hLog) {
         if (hDriver == INVALID_HANDLE_VALUE) return FALSE;

         CLEAR_EPT_BREAKPOINT_REQUEST Request;
         Request.Handle = hLog;
         DWORD BytesReturned = 0;

         return DeviceIoControl(hDriver, IOCTL_CLEAR_EPT_BREAKPOINT,
             &Request, sizeof(Request),
             NULL, 0,
             &BytesReturned, NULL);
    }

    #define IOCTL_DISABLE_EPT_BREAKPOINT            \
        CTL_CODE(                                   \
            FILE_DEVICE_VVMM,                       \
            3421,                                   \
            METHOD_BUFFERED,                        \
            FILE_READ_ACCESS | FILE_WRITE_ACCESS)

    typedef struct _DISABLE_EPT_BREAKPOINT_REQUEST {
        HANDLE Handle;
    } DISABLE_EPT_BREAKPOINT_REQUEST, *PDISABLE_EPT_BREAKPOINT_REQUEST;

    BOOL ManualDisableEptBreakpoint(HANDLE hLog) {
         if (hDriver == INVALID_HANDLE_VALUE) return FALSE;

         DISABLE_EPT_BREAKPOINT_REQUEST Request;
         Request.Handle = hLog;
         DWORD BytesReturned = 0;

         return DeviceIoControl(hDriver, IOCTL_DISABLE_EPT_BREAKPOINT,
             &Request, sizeof(Request),
             NULL, 0,
             &BytesReturned, NULL);
    }
}

DWORD WINAPI AddressConfigUpdate(LPVOID);
DWORD WINAPI CheckVtable(LPVOID);
AddressConfig::AddressConfigItem::AddressConfigItem()
{
	ModuleBase = 0;
	FinalAddress = 0;
	AccessType = EPT_BREAKPOINT_TYPE::EptBreakpointTypeInvalid;
	AccessSize = EPT_BREAKPOINT_SIZE::EptBreakpointSizeInvalid;
	EptStatus = 0;
}
void AddressConfigItem::SetModuleBase(uintptr_t Base, std::string modname)
{
	ModuleBase = Base;
	ModuleName = modname;
}

void AddressConfigItem::AddSubOffset(uintptr_t Offset)
{
	OffsetVector.push_back(Offset);
}

void AddressConfig::AddressConfigItem::SetAccessType(EPT_BREAKPOINT_TYPE Type)
{
	AccessType = Type;
}

void AddressConfig::AddressConfigItem::SetAccessSize(EPT_BREAKPOINT_SIZE Size)
{
	AccessSize = Size;
}

void AddressConfig::AddressConfigItem::SetDescriptor(std::string Desc)
{
	Descriptor = Desc;
}

void AddressConfig::AddressConfigItem::Clear()
{
	for (auto& EptHandle : EptHandleVector)
	{
		if (EptHandle)
		{
			ManualClearEptBreakpoint(EptHandle);
		}
	}

}
void AddressConfig::AddressConfigItem::Disable()
{
	for (auto& EptHandle : EptHandleVector)
	{
		if (EptHandle)
		{
			ManualDisableEptBreakpoint(EptHandle);
		}
	}

}
uintptr_t AddressConfig::AddressConfigItem::UpdateFinalAddress()
{
	uintptr_t Base = ModuleBase;
	uintptr_t FinalBase = 0;
	if (OffsetVector.size() == 0)
	{
		return Base;
	}

	for (auto& offset : OffsetVector)
	{
		FinalBase = Base + offset;    
		
		if (!AddressConfig::hTargetProcess) {
			return 0;
		}

		uintptr_t NextBase = 0;
		if (ReadProcessMemory(AddressConfig::hTargetProcess, (LPCVOID)FinalBase, &NextBase, sizeof(NextBase), NULL)) {
			Base = NextBase;
		}
		else {
			return 0;
		}
	}
	return FinalBase;
}
void AddressConfig::AddressConfigItem::Update()
{
	uintptr_t FinalBase = UpdateFinalAddress();
	if (FinalBase && FinalBase != FinalAddress)
	{
		FinalAddress = FinalBase;
		PEPT_BREAKPOINT_LOG EptLog = 0;

		if (AccessType == EPT_BREAKPOINT_TYPE::EptBreakpointTypeWrite)
		{
			//
			DWORD Protect = 0;
			VirtualProtect((PVOID)FinalAddress, 0x8, PAGE_EXECUTE_READWRITE, &Protect);
			__try
			{
				*(char*)FinalAddress = *(char*)FinalAddress;
			}
			__except (1)
			{

			}
			VirtualProtect((PVOID)FinalAddress, 0x8, Protect, &Protect);
			// char tmp[9] = "\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF";
			// 
			// printf("%p %p\n", *(uintptr_t*)FinalAddress, tmp);
			// fps_nt->kernel_writeprocessmemory(GetCurrentProcessId(),  (PVOID)tmp, (PVOID)FinalAddress, 8);
			// printf("%p %p\n", *(uintptr_t*)FinalAddress,tmp);
		}
		// HANDLE Handle = vt_setbreakpoint(AddressConfig::TargetPid, FinalAddress, AccessType, AccessSize, &EptLog);
        printf("[DEBUG] Calling ManualSetEptBreakpoint...\n");
        HANDLE Handle = ManualSetEptBreakpoint(AddressConfig::TargetPid, FinalAddress, AccessType, AccessSize, &EptLog);
        printf("[DEBUG] ManualSetEptBreakpoint returned. Handle: %p, EptLog: %p\n", Handle, EptLog);
		EptLogVector.push_back(EptLog);
		EptHandleVector.push_back(Handle);
	}
}
void AddressConfig::AddressConfigItem::Show()
{

	for (size_t i = 0; i < OffsetVector.size(); i++)
	{
		if (i == 0)
		{
			char PathA[256] = "";
			sprintf(PathA, "%s+0x%X", ModuleName.c_str(), OffsetVector[i]);
		}
		else
		{
			char PathA[256] = "";
			sprintf(PathA, "]+0x%X", OffsetVector[i]);
		}
	}
}
void AddressConfig::AddAddressConfigItem(AddressConfigItem& Item)
{
	AddressConfigVector.push_back(Item);
}

void AddressConfig::Run()
{

	StopUpdate = false;
	for (auto& item : AddressConfigVector)
	{
		item.Update();
	}
	//hThread = CreateThread(0, 0, AddressConfigUpdate, 0, 0, 0);

}

void AddressConfig::Show()
{


}

void AddressConfig::StopRead()
{
	StopUpdate = true;
	//WaitForSingleObject(hThread, 1000 * 5);
	//TerminateThread(hThread, 0);//
	for (auto& item : AddressConfigVector)
	{
		if (item.AccessType == EptBreakpointTypeRead) {
			item.Disable();
		}
	}

}

void AddressConfig::Stop()
{
	StopUpdate = true;
	//WaitForSingleObject(hThread, 1000*5);
	//TerminateThread(hThread, 0);//
#ifdef TEST_MY
	if (aimbotenable) {
		TerminateThread(tmpThread, 0);
	}
#endif // TEST_MY
	
	for (auto& item : AddressConfigVector)
	{
		item.Clear();
	}
	// vt_verify_all_clear();

}
int64_t get_local_time_new_new()
{
	LARGE_INTEGER StartingTime, freq;
	QueryPerformanceFrequency(&freq);
	QueryPerformanceCounter(&StartingTime);
	return (StartingTime.QuadPart * 1000) / freq.QuadPart;
}

DWORD WINAPI AddressConfigUpdate(LPVOID)
{
	while (!StopUpdate)
	{
		for (auto& item : AddressConfigVector)
		{
			item.Update();
		}
		Sleep(1000);
	}
	return 0;
}


/*
DWORD WINAPI CheckVtable(LPVOID)
{
	// for (auto& item : AddressConfigVector) {
	// 	if (item.AccessType == EptBreakpointTypeWrite && item.UseVt == 0) {
	// 		
	// 	}
	// }
	while (true)
	{
		
		for (auto& item : AddressConfigVector)
		{
			// if (item.AccessType == EptBreakpointTypeWrite && item.UseVt == 2 && GetAsyncKeyState(VK_LBUTTON)) {
			// 	item.set
			// }
			if (item.AccessType == EptBreakpointTypeWrite && item.UseVt == 0 && GetAsyncKeyState(VK_LBUTTON)) {
				if (item.funcWatchInfo.funcsize) {
					if (item.funcWatchInfo.SourceCrc == 0) {
						BYTE* func_addr = (BYTE*)item.UpdateFinalAddress();
						if (!func_addr || IsBadReadPtr(func_addr, 8)) {
							continue;
						}
						item.funcWatchInfo.SourceCrc = tinycrc::crc32((BYTE*)item.UpdateFinalAddress(), item.funcWatchInfo.funcsize);
						for (int offset = 0; offset < item.funcWatchInfo.funcsize; offset++) {
							item.funcWatchInfo.tmp_func[offset] = func_addr[offset];
						}
					}
					if (item.funcWatchInfo.SourceCrc != tinycrc::crc32((BYTE*)item.UpdateFinalAddress(), item.funcWatchInfo.funcsize)) {
						item.funcWatchInfo.changedtime.push_back(get_local_time_new_new());
						if (item.funcWatchInfo.isscan == 0) {
							BYTE* func_addr = (BYTE*)item.UpdateFinalAddress();
							for (int offset = 0; offset < item.funcWatchInfo.funcsize; offset++) {
								if (item.funcWatchInfo.tmp_func[offset] != func_addr[offset]) {
									item.funcWatchInfo.changedoffset.push_back(offset);
									offset += 0x30;
								}
							}
							item.funcWatchInfo.isscan = 1;
						}
						//printf("%p %s %p %p\n", item.UpdateFinalAddress(), item.Descriptor.c_str(), tinycrc::crc32((BYTE*)item.UpdateFinalAddress(), item.funcWatchInfo.funcsize), item.funcWatchInfo.SourceCrc);

					}
				}
				else {
					VtableWatchInfo tmpInfo;
					item.vtableWatchInfo.watchaddress = item.UpdateFinalAddress();
					item.vtableWatchInfo.sourcefunc = item.SourceAddress;
					if (IsBadReadPtr((void*)item.vtableWatchInfo.watchaddress, 8)) {
						continue;
					}
					if (*(uintptr_t*)(item.vtableWatchInfo.watchaddress) == item.vtableWatchInfo.sourcefunc) {

						//printf("%p\n", *(uintptr_t*)FinalBase);
					}
					else
					{
						item.vtableWatchInfo.changedtime.push_back(get_local_time_new_new());
						//printf("%p %p\n", *(uintptr_t*)(item.vtableWatchInfo.watchaddress), item.vtableWatchInfo.sourcefunc);
						item.vtableWatchInfo.changedvalue.push_back(*(uintptr_t*)(item.vtableWatchInfo.watchaddress));
					}
				}
			}
		}
		Sleep(20);
	}
	return 0;
}
*/