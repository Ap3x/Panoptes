// Purpose: Tests the Panoptes AMSI provider in two ways:
//          1. Direct: loads ..\PanoptesAmsi<arch>.dll, creates the provider through
//             DllGetClassObject and calls Scan/Notify/DisplayName with an in-memory IAmsiStream.
//             Needs no registration.
//          2. End to end (--amsi): AmsiInitialize/AmsiScanBuffer through the system amsi.dll,
//             which only reaches the provider once it is registered (regsvr32). Checks that
//             amsi.dll returns the provider's AMSI_RESULT to the caller.
//          The test marker is built at run time, so this file's own bytes never match it.
// Target:  Windows 10 22H2 (build 19045) x64/x86. Lab use only.
#include <Windows.h>
#include <amsi.h>
#include <stdio.h>
#include <string>
#include "amsi_provider.h"

#ifdef _WIN64
#define ARCH L"x64"
#else
#define ARCH L"x86"
#endif

static int g_Failures = 0;

static void Check(bool ok, const char* what)
{
	printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
	{
		g_Failures++;
	}
}

static std::wstring Marker()
{
	// Same string as PANOPTES_AMSI_TEST_MARKER, assembled here
	std::wstring marker = L"PanoptesAmsi";
	marker += L"TestSample-";
	marker += L"8f3c2a71";
	return marker;
}

#pragma region In-memory IAmsiStream

class BufferStream final : public IAmsiStream
{
public:
	BufferStream(const void* data, ULONG size, PCWSTR appName, PCWSTR contentName, bool exposeAddress)
		: m_Data((const BYTE*)data), m_Size(size), m_AppName(appName), m_ContentName(contentName),
		  m_ExposeAddress(exposeAddress) {}

	STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override
	{
		if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, __uuidof(IAmsiStream)))
		{
			*ppv = this;
			return S_OK;
		}
		*ppv = nullptr;
		return E_NOINTERFACE;
	}
	STDMETHODIMP_(ULONG) AddRef() override { return 2; }
	STDMETHODIMP_(ULONG) Release() override { return 1; }

	STDMETHODIMP GetAttribute(AMSI_ATTRIBUTE attribute, ULONG dataSize, unsigned char* data, ULONG* retData) override
	{
		switch (attribute)
		{
		case AMSI_ATTRIBUTE_APP_NAME:
			return String(m_AppName, dataSize, data, retData);
		case AMSI_ATTRIBUTE_CONTENT_NAME:
			return String(m_ContentName, dataSize, data, retData);
		case AMSI_ATTRIBUTE_CONTENT_SIZE:
			return Number(m_Size, dataSize, data, retData);
		// Pointer-sized and exact, as amsi.dll requires (x86 amsi.dll fails an 8-byte request)
		case AMSI_ATTRIBUTE_SESSION:
			return Pointer(0x1234, dataSize, data, retData);
		case AMSI_ATTRIBUTE_CONTENT_ADDRESS:
			if (!m_ExposeAddress)
				return E_NOTIMPL;
			return Pointer((ULONG_PTR)m_Data, dataSize, data, retData);
		default:
			return E_NOTIMPL;
		}
	}

	STDMETHODIMP Read(ULONGLONG position, ULONG size, unsigned char* buffer, ULONG* readSize) override
	{
		*readSize = 0;
		if (position >= m_Size)
			return E_INVALIDARG;
		ULONG count = (ULONG)min((ULONGLONG)size, m_Size - position);
		memcpy(buffer, m_Data + position, count);
		*readSize = count;
		return S_OK;
	}

private:
	static HRESULT String(PCWSTR value, ULONG dataSize, unsigned char* data, ULONG* retData)
	{
		ULONG bytes = (ULONG)((wcslen(value) + 1) * sizeof(wchar_t));
		*retData = bytes;
		if (dataSize < bytes)
			return E_NOT_SUFFICIENT_BUFFER;
		memcpy(data, value, bytes);
		return S_OK;
	}
	static HRESULT Pointer(ULONG_PTR value, ULONG dataSize, unsigned char* data, ULONG* retData)
	{
		*retData = sizeof(ULONG_PTR);
		if (dataSize != sizeof(ULONG_PTR))
			return E_INVALIDARG;
		memcpy(data, &value, sizeof(value));
		return S_OK;
	}
	static HRESULT Number(ULONGLONG value, ULONG dataSize, unsigned char* data, ULONG* retData)
	{
		*retData = sizeof(ULONGLONG);
		if (dataSize < sizeof(ULONGLONG))
			return E_NOT_SUFFICIENT_BUFFER;
		memcpy(data, &value, sizeof(value));
		return S_OK;
	}

	const BYTE* m_Data;
	ULONG m_Size;
	PCWSTR m_AppName;
	PCWSTR m_ContentName;
	bool m_ExposeAddress;
};

#pragma endregion

static AMSI_RESULT ScanText(IAntimalwareProvider* provider, const std::wstring& text, bool exposeAddress)
{
	BufferStream stream(text.data(), (ULONG)(text.size() * sizeof(wchar_t)), L"Test_PanoptesAmsi",
		L"C:\\test\\script.ps1", exposeAddress);
	AMSI_RESULT result = AMSI_RESULT_CLEAN;
	HRESULT hr = provider->Scan(&stream, &result);
	return SUCCEEDED(hr) ? result : (AMSI_RESULT)0xFFFFFFFF;
}

static void TestDirect(PCWSTR dllPath)
{
	wprintf(L"Direct provider test (%s)\n", dllPath);
	HMODULE module = LoadLibraryW(dllPath);
	Check(module != nullptr, "load the provider DLL");
	if (module == nullptr)
		return;

	auto getClassObject = (HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, LPVOID*))GetProcAddress(module, "DllGetClassObject");
	Check(getClassObject != nullptr, "DllGetClassObject is exported");
	if (getClassObject == nullptr)
		return;

	IClassFactory* factory = nullptr;
	Check(SUCCEEDED(getClassObject(CLSID_PanoptesAmsiProvider, IID_IClassFactory, (void**)&factory)), "get the class factory");
	if (factory == nullptr)
		return;
	IAntimalwareProvider* provider = nullptr;
	Check(SUCCEEDED(factory->CreateInstance(nullptr, __uuidof(IAntimalwareProvider), (void**)&provider)), "create IAntimalwareProvider");
	factory->Release();
	if (provider == nullptr)
		return;

	LPWSTR name = nullptr;
	Check(SUCCEEDED(provider->DisplayName(&name)) && name != nullptr && wcscmp(name, PANOPTES_AMSI_DISPLAY_NAME) == 0, "DisplayName");
	CoTaskMemFree(name);

	Check(ScanText(provider, L"Write-Output 'hello'", true) == AMSI_RESULT_NOT_DETECTED, "clean script (content address) -> NOT_DETECTED");
	Check(ScanText(provider, L"Write-Output 'hello'", false) == AMSI_RESULT_NOT_DETECTED, "clean script (IAmsiStream::Read) -> NOT_DETECTED");
	Check(ScanText(provider, L"$x = '" + Marker() + L"'", true) == AMSI_RESULT_DETECTED, "test marker (content address) -> DETECTED");
	Check(ScanText(provider, L"$x = '" + Marker() + L"'", false) == AMSI_RESULT_DETECTED, "test marker (IAmsiStream::Read) -> DETECTED");
	// Indicators are only reported unless HKLM\SOFTWARE\Panoptes AmsiBlockIndicators is 1
	Check(ScanText(provider, L"[Ref].Assembly.GetType('System.Management.Automation.Amsi'+'Utils')", true) == AMSI_RESULT_NOT_DETECTED,
		"split indicator is not matched -> NOT_DETECTED");
	Check(ScanText(provider, L"", true) == AMSI_RESULT_NOT_DETECTED, "empty content -> NOT_DETECTED");

	IAntimalwareProvider2* provider2 = nullptr;
	Check(SUCCEEDED(provider->QueryInterface(__uuidof(IAntimalwareProvider2), (void**)&provider2)), "QueryInterface IAntimalwareProvider2");
	if (provider2 != nullptr)
	{
		std::wstring text = Marker();
		AMSI_RESULT result = AMSI_RESULT_CLEAN;
		HRESULT hr = provider2->Notify((PVOID)text.data(), (ULONG)(text.size() * sizeof(wchar_t)), L"notify-content", L"Test_PanoptesAmsi", &result);
		Check(SUCCEEDED(hr) && result == AMSI_RESULT_DETECTED, "Notify with test marker -> DETECTED");
		provider2->Release();
	}

	provider->CloseSession(0x1234);
	provider->Release();
}

static bool ProviderRegistered()
{
	HKEY key = nullptr;
	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\AMSI\\Providers\\" PANOPTES_AMSI_CLSID_STRING, 0, KEY_READ, &key) != ERROR_SUCCESS)
		return false;
	RegCloseKey(key);
	return true;
}

static int TestAmsi()
{
	printf("End-to-end test through amsi.dll (AmsiScanBuffer)\n");
	if (!ProviderRegistered())
	{
		printf("  [SKIPPED] the provider is not registered for this architecture (regsvr32 PanoptesAmsi" "%ls" ".dll)\n", ARCH);
		return 0;
	}

	HAMSICONTEXT context = nullptr;
	HRESULT hr = AmsiInitialize(L"Test_PanoptesAmsi", &context);
	Check(SUCCEEDED(hr), "AmsiInitialize");
	if (FAILED(hr))
		return 1;
	HAMSISESSION session = nullptr;
	Check(SUCCEEDED(AmsiOpenSession(context, &session)), "AmsiOpenSession");

	std::wstring clean = L"Write-Output 'panoptes amsi clean sample'";
	AMSI_RESULT result = AMSI_RESULT_CLEAN;
	hr = AmsiScanBuffer(context, (PVOID)clean.data(), (ULONG)(clean.size() * sizeof(wchar_t)), L"clean.ps1", session, &result);
	printf("  clean sample: hr=0x%08lx result=%u\n", hr, (unsigned)result);
	Check(SUCCEEDED(hr) && !AmsiResultIsMalware(result), "clean sample is not malware");

	std::wstring marked = L"Write-Output '" + Marker() + L"'";
	hr = AmsiScanBuffer(context, (PVOID)marked.data(), (ULONG)(marked.size() * sizeof(wchar_t)), L"marker.ps1", session, &result);
	printf("  marker sample: hr=0x%08lx result=%u\n", hr, (unsigned)result);
	Check(SUCCEEDED(hr) && AmsiResultIsMalware(result), "marker sample is malware (the provider's AMSI_RESULT_DETECTED is respected)");

	AmsiCloseSession(context, session);
	AmsiUninitialize(context);
	return 0;
}

int wmain(int argc, wchar_t** argv)
{
	wchar_t self[MAX_PATH];
	GetModuleFileNameW(nullptr, self, ARRAYSIZE(self));
	std::wstring dll = self;
	dll = dll.substr(0, dll.find_last_of(L'\\'));
	dll += L"\\..\\PanoptesAmsi" ARCH L".dll";

	bool amsi = false;
	for (int i = 1; i < argc; i++)
	{
		if (wcscmp(argv[i], L"--amsi") == 0)
			amsi = true;
		else if (wcscmp(argv[i], L"--dll") == 0 && i + 1 < argc)
			dll = argv[++i];
	}

	CoInitializeEx(nullptr, COINIT_MULTITHREADED);
	TestDirect(dll.c_str());
	if (amsi)
		TestAmsi();
	CoUninitialize();

	printf(g_Failures == 0 ? "All checks passed\n" : "%d check(s) failed\n", g_Failures);
	return g_Failures == 0 ? 0 : 1;
}
