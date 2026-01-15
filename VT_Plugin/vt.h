#pragma once

#include "vt_struct.h"
#include <string>
#include <windows.h>
#include <tlhelp32.h>
#include <DbgHelp.h>
#include <Shlwapi.h>
#pragma comment(lib, "Dbghelp.lib")
#pragma comment(lib, "Shlwapi.lib")
#pragma comment(lib, "../VivienneTests.lib")

int vt_Initialization();
HANDLE vt_setbreakpoint(int pid, uintptr_t address, EPT_BREAKPOINT_TYPE breakpoint_type, EPT_BREAKPOINT_SIZE breakpoint_size, PEPT_BREAKPOINT_LOG* pLog);
BOOL vt_clearbreakpoint(HANDLE hLog);
BOOL vt_disablebreakpoint(HANDLE hLog);
BOOL vt_verify_all_clear();
void vt_termination();


struct vt_scan
{
	uintptr_t address;
	int type;
	int size;
	char decription[64];
};
#define MI_HIGHEST_USER_ADDRESS (PVOID) (ULONG_PTR)((0x80000000000 - 0x10000 - 1)) // highest user address
#define SystemModuleInformationClass  11
#define MAXIMUM_FILENAME_LENGTH         256
typedef struct
{
	PVOID section;
	PVOID MappedBase;
	PVOID ImageBase;
	ULONG ImageSize;
	ULONG Flags;
	USHORT LoadOrderIndex;
	USHORT InitOrderIndex;
	USHORT LoadCount;
	USHORT PathLength;
	char ImageName[MAXIMUM_FILENAME_LENGTH];

}SYSTEM_MODULE, * PSYSTEM_MODULE;

typedef struct
{
	ULONG ModuleCount;
	SYSTEM_MODULE Module[0];
}SYSTEM_MODULE_INFORMATION, * PSYSTEM_MODULE_INFORMATION;

extern "C" DECLSPEC_IMPORT int ZwQuerySystemInformation(
	ULONG SystemInformationClass,
	PVOID SystemInformation,
	ULONG SystemInformationLength,
	PULONG ReturnLength OPTIONAL
);

inline bool FindAddressKernelModule(uintptr_t ptr, SYSTEM_MODULE* buffer)
{
	NTSTATUS ntStatus;
	ULONG count;
	ULONG BufferSize = 0;

	PSYSTEM_MODULE_INFORMATION pSystemModuleInformation = NULL;
	PSYSTEM_MODULE pSystemModule = NULL;

	ZwQuerySystemInformation(SystemModuleInformationClass, NULL, 0, &BufferSize);
	pSystemModuleInformation = (PSYSTEM_MODULE_INFORMATION)malloc(BufferSize);
	if (pSystemModuleInformation == NULL)
	{
		return false;
	}
	ntStatus = ZwQuerySystemInformation(SystemModuleInformationClass, pSystemModuleInformation, BufferSize, NULL);
	if (ntStatus != 0)
	{
		free(pSystemModuleInformation);
		return false;
	}

	pSystemModule = pSystemModuleInformation->Module;

	for (count = 0; count < pSystemModuleInformation->ModuleCount; count++)
	{
		if ((ptr >= (uintptr_t)pSystemModule[count].ImageBase) 
			&& (ptr <(pSystemModule[count].ImageSize + (uintptr_t)pSystemModule[count].ImageBase)))
		{
			*buffer = pSystemModule[count];
			return true;
		}
	}
	return false;
}
class VT
{
public:
	VT();
	~VT();

	uintptr_t GameBase = 0;
	int GamePid = 0;

	bool status = false;
	// std::string CurrentPathStrA = "";

	vt_scan scan_info[100];

	int ept_logs_count;
	PEPT_BREAKPOINT_LOG ept_logs[100];
	HANDLE ept_handle[100];

	bool Init(int customPid = 0);
	bool StartScan();
	bool SaveScanResult();

	// End scan
    bool EndScan();
	void StopRead();
};



class MemoryRegion
{
public:

	std::string currenthash;
	DWORD	  pid;
	uintptr_t fault_va; // Instruction address accessing monitored memory
	uintptr_t module_base;
	uintptr_t region_base;
	uintptr_t size;
	char module_name[MAX_PATH];
	char exe_path[MAX_PATH];
	MemoryRegion()
	{
		pid = 0;
		fault_va = 0;
		module_base = 0;
		region_base = 0;
		size = 0;
		memset(module_name, 0, sizeof(module_name));
		memset(exe_path, 0, sizeof(exe_path));
	}
	MemoryRegion(DWORD dwPid, uintptr_t va)
	{
		pid = dwPid;
		fault_va = va;
		module_base = 0;
		region_base = 0;
		size = 0x1000;
		memset(module_name, 0, sizeof(module_name));
		memset(exe_path, 0, sizeof(exe_path));
		
		// if (pid == GetCurrentProcessId())
		// {
		// 	if (!GetModuleInfo())
		// 	{
		// 		GetRegionInfo();
		// 	}
		// }
		// 
		// CHAR ProcessPath[MAX_PATH];
		// HANDLE Process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
		// if (Process)
		// {
		// 	GetModuleFileNameExA(Process, NULL, exe_path, MAX_PATH);
		// 	CloseHandle(Process);
		// }
	}


	// Overloading < operator: set compares 2 elements twice, swapping roles. Returns false if equal (a<b and b<a false means a==b), no insertion.
    // If a<b false and b<a true, perform sorted insertion.
    bool operator < (const MemoryRegion& right) const
	{
		if (this->pid < right.pid)
			return true;
		// if (this->module_base < right.module_base)
		// 	return true;
		// if (this->region_base < right.region_base)
		// 	return true;
		return false;
	}
	void Show()const
	{
		//printf("pid:%d fault_va:%p module_base:%p region_base:%p size:%p module_name:%s exe_path:%s\n",
		//	pid, fault_va, module_base, region_base, size, module_name, exe_path
		//);
	}
	void Dump(std::string dir) const
	{
		std::string dump_path;

		// Kernel mode address, read via driver
        //if ((PVOID)fault_va >= MI_HIGHEST_USER_ADDRESS)
		//{
		//	SYSTEM_MODULE sm = { 0 };
		//	uintptr_t dump_va = 0;
		//	uintptr_t dump_size = 0;
		//	if (FindAddressKernelModule(fault_va, &sm))
		//	{
		//		if (strstr(sm.ImageName, "ntoskrnl.exe"))
		//		{
		//			// If read by kernel code, do not dump. Can be changed to stack trace based later.
		//			return;
		//		}
		//		dump_va = (uintptr_t)sm.ImageBase;
		//		dump_size = sm.ImageSize;
		//	}
		//	else
		//	{
		//		dump_va = fault_va - (fault_va % 0x1000);
		//		dump_size = 0x1000;
		//		
		//	}
		//	char* memory = (char*)malloc(dump_size);
		//	if (memory)
		//	{
		//		char addr_str[200] = { 0 };
		//		sprintf(addr_str, "%p", dump_va);
		//		dump_path = dir + "\\";
		//		dump_path = dump_path + addr_str;
		//		memset(memory, 0, dump_size);
		//		if (fps_nt->kernel_readprocessmemory(pid, memory, (PVOID)(dump_va), dump_size))
		//		{
		//			FILE* fp = fopen(dump_path.c_str(), "wb");
		//			if (fp)
		//			{
		//				fwrite(memory, 1, size, fp);
		//				fclose(fp);
		//			}
		//		}
		//		free(memory);
		//	}
		//	return;
		//}
		//
		//
		
		// External cheats create dmp file directly
        // if (pid != GetCurrentProcessId())
		// {
		// 	if (StrStrIA(exe_path, "tdi\\App.exe"))
		// 	{
		// 		//printf("No dmp tdi\n");
		// 		return;
		// 	}
		// 	char dump_path[MAX_PATH] = { 0 };
		// 	if (strlen(exe_path) > 0)
		// 	{
		// 		const char* exe_name = strrchr(exe_path, '\\');
		// 		sprintf(dump_path, "%s\\%s.dmp", dir.c_str(), exe_name ? exe_name + 1 : exe_path);
		// 	}
		// 	else
		// 	{
		// 		sprintf(dump_path, "%s\\%d.dmp", dir.c_str(), pid);
		// 	}
		// 	HANDLE hFile = CreateFileA(dump_path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
		// 	if ((int)hFile > 0)
		// 	{
		// 		HANDLE Process = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
		// 		if (Process)
		// 		{
		// 			
		// 			if (!MiniDumpWriteDump(Process, pid, hFile, MINIDUMP_TYPE::MiniDumpWithFullMemory, NULL, NULL, NULL))
		// 			{
		// 				printf("MiniDumpWriteDump pid:%d failed error:%d\n", pid, GetLastError());
		// 			}
		// 			else
		// 			{
		// 				LARGE_INTEGER file_size = { 0 };
		// 				GetFileSizeEx(hFile, &file_size);
		// 				bool too_large = false;
		// 				if (file_size.QuadPart > (1024 * 1024 * 100))
		// 				{
		// 					too_large = true;
		// 				}
		// 				if (too_large)
		// 				{
		// 					DeleteFileA(dump_path);
		// 				}
		// 			}
		// 			CloseHandle(hFile);
		// 			CloseHandle(Process);
		// 		}
		// 		else
		// 		{
		// 			printf("OpenProcess failed pid:%d error:%d\n", pid, GetLastError());
		// 		}
		// 	}
		// 	else
		// 	{
		// 		printf("CreateFileA failed path:%s error:%d\n", dump_path, GetLastError());
		// 	}
		// 	return;
		// }
		// if (module_base)
		// {
		// 	char addr_str[200] = { 0 };
		// 	sprintf(addr_str, "%p", module_base);
		// 	dump_path = dir + "\\";
		// 	dump_path = dump_path + addr_str;
		// 
		// 	char* memory = (char*)malloc(size);
		// 	if (memory)
		// 	{
		// 		HANDLE Process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
		// 		if (Process)
		// 		{
		// 			SIZE_T read_size = 0;
		// 			if (ReadProcessMemory(Process, (PVOID)module_base, memory, size, &read_size))
		// 			{
		// 				FILE* fp = fopen(dump_path.c_str(), "wb");
		// 				if (fp)
		// 				{
		// 					fwrite(memory, 1, size, fp);
		// 					fclose(fp);
		// 				}
		// 			}
		// 			CloseHandle(Process);
		// 		}
		// 		free(memory);
		// 	}
		// 	return;
		// }
		// if (region_base)
		// {
		// 	char addr_str[200] = { 0 };
		// 	sprintf(addr_str, "%p", region_base);
		// 	dump_path = dir + "\\";
		// 	dump_path = dump_path + addr_str;
		// 
		// 	char* memory = (char*)malloc(size);
		// 	if (memory)
		// 	{
		// 		memset(memory, 0, size);
		// 		HANDLE Process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
		// 		if (Process)
		// 		{
		// 			SIZE_T read_size = 0;
		// 			if (ReadProcessMemory(Process, (PVOID)region_base, memory, size, &read_size))
		// 			{
		// 				FILE* fp = fopen(dump_path.c_str(), "wb");
		// 				if (fp)
		// 				{
		// 					fwrite(memory, 1, size, fp);
		// 					fclose(fp);
		// 				}
		// 			}
		// 			CloseHandle(Process);
		// 		}
		// 	}
		// 	return;
		// }
		printf("Dump Shellcode %p\n", fault_va % 0x1000);

		char* memory = (char*)malloc(0x1000);
		if (memory)
		{
			char addr_str[200] = { 0 };
			sprintf(addr_str, "FPSSC_%p", fault_va - (fault_va % 0x1000));
			//dump_path = dir + "\\";
			dump_path = "C:\\";
			dump_path = dump_path + addr_str;
			printf("Shellcode file name %s\n", addr_str);
			memset(memory, 0, size);
			//if (fps_nt->kernel_readprocessmemory(pid, (PVOID)(fault_va - (fault_va % 0x1000)), memory, 0x1000))
			//{
			//	printf("Shellcode read success\n");
			//	while (1) {
			//		FILE* fp = fopen(dump_path.c_str(), "wb");
			//		if (fp)
			//		{
			//			fwrite(memory, 1, size, fp);
			//			fclose(fp);
			//			printf("Shellcode save success\n", addr_str);
			//			break;
			//		}
			//		else {
			//			printf("Shellcode save failed\n");
			//		}
			//	}
			//	
			//}
			free(memory);

		}
	}
	bool GetModuleInfo()
	{

		HANDLE hModuleSnap = INVALID_HANDLE_VALUE;
		MODULEENTRY32 me32;

		//  Take a snapshot of all modules in the specified process. 
		hModuleSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
		if (hModuleSnap == INVALID_HANDLE_VALUE)
		{
			printf("CreateToolhelp32Snapshot failed pid:%d error:%d\n", pid, GetLastError());
			return false;
		}

		//  Set the size of the structure before using it. 
		me32.dwSize = sizeof(me32);

		//  Retrieve information about the first module, 
		//  and exit if unsuccessful 
		if (!Module32First(hModuleSnap, &me32))
		{
			printf("Module32First failed pid:%d error:%d\n", pid, GetLastError());
			CloseHandle(hModuleSnap);     // Must clean up the snapshot object! 
			return false;
		}

		//  Now walk the module list of the process, 
		//  and display information about each module 
		do
		{
			if (fault_va >= (uintptr_t)me32.modBaseAddr && fault_va < ((uintptr_t)me32.modBaseAddr + me32.modBaseSize))
			{
				sprintf(module_name, "%ws", me32.szModule);
				sprintf(exe_path, "%ws", me32.szExePath);
				module_base = (uintptr_t)me32.modBaseAddr;
				size = me32.modBaseSize;
				printf("GetModuleInfo success module_base:%p size:%p\n", (void*)module_base, (void*)size);
				return true;
			}

		} while (Module32Next(hModuleSnap, &me32));

		//  Do not forget to clean up the snapshot object. 
		CloseHandle(hModuleSnap);
		return false;
	}
	void GetRegionInfo()
	{
		HANDLE Process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
		if (Process)
		{
			MEMORY_BASIC_INFORMATION m = { 0 };
			if (VirtualQueryEx(Process, (PVOID)fault_va, &m, sizeof(MEMORY_BASIC_INFORMATION))) {
				region_base = (uintptr_t)m.AllocationBase;
				size = m.RegionSize;
				printf("VirtualQueryEx success AllocationBase:%p RegionSize:%p BaseAddress:%p Protect:%08x\n", m.AllocationBase, m.RegionSize, m.BaseAddress, m.Protect);
			}
			else
			{
				printf("VirtualQueryEx failed pid:%d error:%d\n", pid, GetLastError());
            }
            // If failed: insufficient privileges, VAD unlink, or kernel access. If user mode, dump page.
            CloseHandle(Process);
        }
        else
        {
            printf("OpenProcess failed pid:%d error:%d\n", pid, GetLastError());
		}
	}


};
