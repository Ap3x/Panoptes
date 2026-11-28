// Purpose: COM plumbing for the Panoptes AMSI provider DLL: DllMain, the class factory,
//          DllGetClassObject/DllCanUnloadNow, and DllRegisterServer/DllUnregisterServer, which
//          register the in-proc server and add it to HKLM\SOFTWARE\Microsoft\AMSI\Providers.
//          Run "regsvr32 PanoptesAmsix64.dll" (and SysWOW64\regsvr32 PanoptesAmsix86.dll for
//          32-bit hosts) from an elevated prompt; /u removes it.
// Target:  Windows 10 22H2 (build 19045) x64/x86. Lab use only.
#include "amsi_provider.h"
#include "amsi_trace.hpp"
#include <new>
#include <strsafe.h>

static HMODULE g_Module = nullptr;

#pragma region Class factory

class PanoptesAmsiFactory final : public IClassFactory
{
public:
	STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override
	{
		if (ppv == nullptr)
		{
			return E_POINTER;
		}
		if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory))
		{
			*ppv = static_cast<IClassFactory*>(this);
			return S_OK;
		}
		*ppv = nullptr;
		return E_NOINTERFACE;
	}
	// A single static instance: its lifetime is the DLL's, so the counts are not tracked
	STDMETHODIMP_(ULONG) AddRef() override { return 2; }
	STDMETHODIMP_(ULONG) Release() override { return 1; }

	STDMETHODIMP CreateInstance(IUnknown* outer, REFIID riid, void** ppv) override
	{
		if (ppv == nullptr)
		{
			return E_POINTER;
		}
		*ppv = nullptr;
		if (outer != nullptr)
		{
			return CLASS_E_NOAGGREGATION;
		}
		PanoptesAmsiProvider* provider = new (std::nothrow) PanoptesAmsiProvider();
		if (provider == nullptr)
		{
			return E_OUTOFMEMORY;
		}
		HRESULT hr = provider->QueryInterface(riid, ppv);
		provider->Release();
		return hr;
	}

	STDMETHODIMP LockServer(BOOL lock) override
	{
		if (lock)
			InterlockedIncrement(&g_LockCount);
		else
			InterlockedDecrement(&g_LockCount);
		return S_OK;
	}
};

static PanoptesAmsiFactory g_Factory;

#pragma endregion

#pragma region Exports

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID reserved)
{
	switch (reason)
	{
	case DLL_PROCESS_ATTACH:
		g_Module = module;
		DisableThreadLibraryCalls(module);
		break;
	case DLL_PROCESS_DETACH:
		// On process exit (reserved != NULL) the provider handle goes with the process
		if (reserved == nullptr)
		{
			AmsiTraceUninit();
		}
		break;
	}
	return TRUE;
}

_Check_return_ STDAPI DllGetClassObject(_In_ REFCLSID rclsid, _In_ REFIID riid, _Outptr_ LPVOID* ppv)
{
	if (ppv == nullptr)
	{
		return E_POINTER;
	}
	*ppv = nullptr;
	if (!IsEqualCLSID(rclsid, CLSID_PanoptesAmsiProvider))
	{
		return CLASS_E_CLASSNOTAVAILABLE;
	}
	return g_Factory.QueryInterface(riid, ppv);
}

__control_entrypoint(DllExport) STDAPI DllCanUnloadNow()
{
	return (g_ObjectCount == 0 && g_LockCount == 0) ? S_OK : S_FALSE;
}

/// @brief Sets HKLM\<SubKey>\[Name] = Value (REG_SZ). Name NULL sets the default value.
static HRESULT SetString(PCWSTR SubKey, PCWSTR Name, PCWSTR Value)
{
	HKEY key = nullptr;
	LSTATUS status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, SubKey, 0, nullptr, REG_OPTION_NON_VOLATILE,
		KEY_SET_VALUE, nullptr, &key, nullptr);
	if (status == ERROR_SUCCESS)
	{
		status = RegSetValueExW(key, Name, 0, REG_SZ, (const BYTE*)Value,
			(DWORD)((wcslen(Value) + 1) * sizeof(wchar_t)));
		RegCloseKey(key);
	}
	return HRESULT_FROM_WIN32(status);
}

// Registered in the registry view of the DLL's own bitness: regsvr32 from System32 writes the
// 64-bit view, SysWOW64\regsvr32 the WOW6432Node view that 32-bit amsi.dll reads
#define CLSID_KEY L"SOFTWARE\\Classes\\CLSID\\" PANOPTES_AMSI_CLSID_STRING
#define AMSI_PROVIDER_KEY L"SOFTWARE\\Microsoft\\AMSI\\Providers\\" PANOPTES_AMSI_CLSID_STRING

STDAPI DllUnregisterServer();

STDAPI DllRegisterServer()
{
	wchar_t path[MAX_PATH];
	DWORD length = GetModuleFileNameW(g_Module, path, ARRAYSIZE(path));
	if (length == 0 || length >= ARRAYSIZE(path))
	{
		return HRESULT_FROM_WIN32(GetLastError());
	}

	HRESULT hr = SetString(CLSID_KEY, nullptr, PANOPTES_AMSI_DISPLAY_NAME);
	if (SUCCEEDED(hr))
		hr = SetString(CLSID_KEY L"\\InprocServer32", nullptr, path);
	// amsi.dll creates providers from whatever thread calls AmsiInitialize
	if (SUCCEEDED(hr))
		hr = SetString(CLSID_KEY L"\\InprocServer32", L"ThreadingModel", L"Both");
	if (SUCCEEDED(hr))
		hr = SetString(AMSI_PROVIDER_KEY, nullptr, PANOPTES_AMSI_DISPLAY_NAME);
	if (FAILED(hr))
	{
		DllUnregisterServer();
	}
	return hr;
}

STDAPI DllUnregisterServer()
{
	// The provider entry first, so amsi.dll stops loading it even if the CLSID delete fails
	LSTATUS provider = RegDeleteTreeW(HKEY_LOCAL_MACHINE, AMSI_PROVIDER_KEY);
	LSTATUS clsid = RegDeleteTreeW(HKEY_LOCAL_MACHINE, CLSID_KEY);
	if (provider != ERROR_SUCCESS && provider != ERROR_FILE_NOT_FOUND)
	{
		return HRESULT_FROM_WIN32(provider);
	}
	if (clsid != ERROR_SUCCESS && clsid != ERROR_FILE_NOT_FOUND)
	{
		return HRESULT_FROM_WIN32(clsid);
	}
	return S_OK;
}

#pragma endregion
