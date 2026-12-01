#include "globals.h"
#include <windows.h>
#include <tlhelp32.h>
#include <cstring>

static DWORD pid_from_name(const std::string& name)
{
	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (snap == INVALID_HANDLE_VALUE)
		return 0;

	PROCESSENTRY32 pe{};
	pe.dwSize = sizeof(pe);

	DWORD pid = 0;
	for (BOOL ok = Process32First(snap, &pe); ok; ok = Process32Next(snap, &pe))
	{
		if (_stricmp(pe.szExeFile, name.c_str()) == 0)
		{
			pid = pe.th32ProcessID;
			break;
		}
	}

	CloseHandle(snap);
	return pid;
}

bool std_inject()
{
	if (g::dllPath.empty() || g::proccessName.empty())
	{
		std::cout << "[-] dllPath / proccessName not set\n";
		return false;
	}

	// option 1 = inject permanently, option 2 = inject and unload again
	const bool temporary = (g::option == 2);

	DWORD pid = pid_from_name(g::proccessName);
	if (!pid)
	{
		std::cout << "[-] process not running: " << g::proccessName << '\n';
		return false;
	}

	HANDLE proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
	if (!proc)
	{
		std::cout << "[-] OpenProcess failed (" << GetLastError() << ")\n";
		return false;
	}

	const SIZE_T size = g::dllPath.size() + 1;
	void* remote = VirtualAllocEx(proc, nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (!remote)
	{
		std::cout << "[-] VirtualAllocEx failed (" << GetLastError() << ")\n";
		CloseHandle(proc);
		return false;
	}

	if (!WriteProcessMemory(proc, remote, g::dllPath.c_str(), size, nullptr))
	{
		std::cout << "[-] WriteProcessMemory failed (" << GetLastError() << ")\n";
		VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
		CloseHandle(proc);
		return false;
	}

	HMODULE k32 = GetModuleHandleA("kernel32.dll");
	auto load_lib = reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(k32, "LoadLibraryA"));
	auto free_lib = reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(k32, "FreeLibrary"));

	HANDLE thread = CreateRemoteThread(proc, nullptr, 0, load_lib, remote, 0, nullptr);
	if (!thread)
	{
		std::cout << "[-] CreateRemoteThread failed (" << GetLastError() << ")\n";
		VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
		CloseHandle(proc);
		return false;
	}

	WaitForSingleObject(thread, INFINITE);

	DWORD hmod = 0;
	GetExitCodeThread(thread, &hmod);
	CloseHandle(thread);

	if (!hmod)
	{
		std::cout << "[-] LoadLibraryA returned NULL in target\n";
		VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
		CloseHandle(proc);
		return false;
	}

	if (temporary && free_lib)
	{
		HANDLE t2 = CreateRemoteThread(proc, nullptr, 0, free_lib,
			reinterpret_cast<void*>(static_cast<ULONG_PTR>(hmod)), 0, nullptr);
		if (t2)
		{
			WaitForSingleObject(t2, INFINITE);
			CloseHandle(t2);
		}
		std::cout << "[+] unloaded again\n";
	}

	VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
	CloseHandle(proc);

	std::cout << "[+] injected into " << g::proccessName << " (pid " << pid << ")\n";
	return true;
}