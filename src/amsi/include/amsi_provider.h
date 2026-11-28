// Purpose: Declares the Panoptes AMSI provider, an in-process COM server implementing
//          IAntimalwareProvider and IAntimalwareProvider2 (amsi.h). amsi.dll loads it into
//          every process that calls AmsiInitialize (PowerShell, WSH JScript/VBScript, Office VBA,
//          .NET Assembly.Load, ...) and hands it each buffer to scan.
// Target:  Windows 10 22H2 (build 19045) x64/x86. Lab use only.
#pragma once
#include <Windows.h>
#include <amsi.h>

// {08D736B9-8E2F-4BF1-BDE9-D3C10F371D92}. The leading 0 is deliberate: amsi.dll enumerates
// HKLM\SOFTWARE\Microsoft\AMSI\Providers in key order and stops at the first provider that
// returns a malware result, so sorting before Defender's {2781761E-...} lets Panoptes see (and
// log) content Defender would block
#define PANOPTES_AMSI_CLSID_STRING L"{08D736B9-8E2F-4BF1-BDE9-D3C10F371D92}"
inline const GUID CLSID_PanoptesAmsiProvider =
	{ 0x08d736b9, 0x8e2f, 0x4bf1, { 0xbd, 0xe9, 0xd3, 0xc1, 0x0f, 0x37, 0x1d, 0x92 } };

#define PANOPTES_AMSI_DISPLAY_NAME L"Panoptes AMSI Provider"

// Content containing this string (ASCII or UTF-16) is always reported as AMSI_RESULT_DETECTED.
// It is Panoptes's own test sample, so a block during validation can only have come from this
// provider and not from Defender. Test scripts build it by concatenation so their own text does
// not match
#define PANOPTES_AMSI_TEST_MARKER "PanoptesAmsiTestSample-8f3c2a71"

// HKLM\SOFTWARE\Panoptes, DWORD AmsiBlockIndicators: 1 = return AMSI_RESULT_DETECTED for
// content matching an indicator as well. Default 0: indicators are only reported
#define PANOPTES_REG_KEY L"SOFTWARE\\Panoptes"
#define PANOPTES_AMSI_BLOCK_VALUE L"AmsiBlockIndicators"

class PanoptesAmsiProvider final : public IAntimalwareProvider2
{
public:
	PanoptesAmsiProvider();

	// IUnknown
	STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override;
	STDMETHODIMP_(ULONG) AddRef() override;
	STDMETHODIMP_(ULONG) Release() override;

	// IAntimalwareProvider
	STDMETHODIMP Scan(IAmsiStream* stream, AMSI_RESULT* result) override;
	STDMETHODIMP_(void) CloseSession(ULONGLONG session) override;
	STDMETHODIMP DisplayName(LPWSTR* displayName) override;

	// IAntimalwareProvider2 (called through AmsiNotifyOperation, which amsi.dll on 19045 does
	// not export; kept so newer builds get the same telemetry)
	STDMETHODIMP Notify(PVOID buffer, ULONG length, LPCWSTR contentName, LPCWSTR appName,
		AMSI_RESULT* pResult) override;

private:
	~PanoptesAmsiProvider();
	LONG m_RefCount;
	BOOL m_BlockIndicators;
};

/// @brief The verdict for one buffer. Exposed for the unit test.
/// @param Indicators Receives the comma-separated names of matching indicators.
AMSI_RESULT PanoptesAmsiEvaluate(const BYTE* Data, SIZE_T Size, BOOL BlockIndicators,
	char* Indicators, SIZE_T IndicatorsSize);

// Object and lock counts for DllCanUnloadNow
extern LONG g_ObjectCount;
extern LONG g_LockCount;
