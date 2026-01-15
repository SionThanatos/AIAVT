#pragma once
#include <Windows.h>
#include <vector>
#include <map>
#include <string>
#include <set>
#include "vt.h"

struct VtableWatchInfo
{
	uintptr_t watchaddress = 0;
	uintptr_t currentfunc=0;
	uintptr_t sourcefunc=0;
	std::vector<INT64> changedtime;
	std::vector<uintptr_t> changedvalue;
};
struct FuncWatchInfo
{
	bool isscan = 0;
	uint32_t SourceCrc;
	uintptr_t funcsize = 0;
	std::vector<INT64> changedtime;
	std::vector<INT64> changedoffset;
	std::vector<BYTE> tmp_func;
};
struct AimbotHookInfo
{
	bool isenable = 0;
	uint32_t hookid = 0;
	std::vector<INT64> calltime;
	std::vector<uintptr_t> calladdress;
};
struct RegCheckInfo
{
	std::string registername;
	std::vector<uintptr_t> offset;
};
struct RegHookInfo
{
	std::vector<uintptr_t> tmpreg;
	std::vector<BYTE> tmpvalue1;
	std::vector<BYTE> tmpvalue2;
	uint32_t id1;
	uint32_t id2;
	uintptr_t regCheckHookOffset;
};
namespace AddressConfig
{
	class AddressConfigItem
	{
	public:
		AddressConfigItem();
		uintptr_t ModuleBase;
		std::vector<uintptr_t> OffsetVector;
		uintptr_t FinalAddress;
		uintptr_t SourceAddress;
		AimbotHookInfo aimbotHookInfo;
		VtableWatchInfo vtableWatchInfo;
		FuncWatchInfo funcWatchInfo;
		std::vector<RegCheckInfo> regCheckInfo;
		RegHookInfo regHookInfo;
		EPT_BREAKPOINT_TYPE AccessType;
		EPT_BREAKPOINT_SIZE AccessSize;
		std::string Descriptor;
		std::string ModuleName;
		bool EptStatus;
		std::vector<HANDLE> EptHandleVector;
		std::vector<PEPT_BREAKPOINT_LOG> EptLogVector;
		// std::vector<SIZE_T> ProcessedCounts; // Replaced by HitCount tracking
		std::vector<uint32_t> ElementHitCounts;
		void SetModuleBase(uintptr_t Base,std::string modname);
		void AddSubOffset(uintptr_t Offset);
		void SetAccessType(EPT_BREAKPOINT_TYPE Type);
		void SetAccessSize(EPT_BREAKPOINT_SIZE Size);
		void SetDescriptor(std::string Desc);
		//void SetEptLog(PEPT_BREAKPOINT_LOG* Eg);
		//PEPT_BREAKPOINT_LOG GetEptLog();
		void Clear();
		void Disable();
		uintptr_t UpdateFinalAddress();
		void Update();
		void Show();
	};


	extern std::vector<AddressConfigItem> AddressConfigVector;
	extern int TargetPid;
	extern HANDLE hTargetProcess;
    extern HANDLE hDriver;
	void AddAddressConfigItem(AddressConfigItem& Item);
	void Run();
	void Show();
	void StopRead();
	void Stop();
    bool InitDriver();
    void UnloadDriver();
}




