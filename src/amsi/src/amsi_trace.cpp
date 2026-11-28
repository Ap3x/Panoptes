// Purpose: "Panoptes.Amsi" ETW TraceLogging provider. Each process that loads the AMSI provider
//          DLL registers its own instance; PanoptesService consumes it in the same real-time
//          session as "Panoptes.Hook" and writes the events to pano.log.
// Target:  Windows 10 22H2 (build 19045) x64/x86. Lab use only.
#include "amsi_trace.hpp"
#include <TraceLoggingProvider.h>
#include <winmeta.h>
#include <stdio.h>

#pragma comment(lib, "advapi32.lib")

// {521C923C-32B7-4B05-A149-9540D657489A}
TRACELOGGING_DEFINE_PROVIDER(g_hAmsiProvider, AMSI_TRACE_PROVIDER_NAME,
	(0x521c923c, 0x32b7, 0x4b05, 0xa1, 0x49, 0x95, 0x40, 0xd6, 0x57, 0x48, 0x9a));

static LONG g_Registered = 0;

VOID AmsiTraceInit()
{
	if (InterlockedCompareExchange(&g_Registered, 1, 0) == 0)
	{
		TraceLoggingRegister(g_hAmsiProvider);
	}
}

VOID AmsiTraceUninit()
{
	if (InterlockedCompareExchange(&g_Registered, 0, 1) == 1)
	{
		TraceLoggingUnregister(g_hAmsiProvider);
	}
}

/// @brief In Debug builds, sends a "[PanoptesAmsi] " line to OutputDebugString.
static VOID DebugScan(const AmsiScanRecord* r)
{
#ifdef _DEBUG
	wchar_t line[512];
	_snwprintf_s(line, _TRUNCATE, L"[PanoptesAmsi] %s app=\"%s\" content=\"%s\" session=0x%llx size=%llu result=%u verdict=%S indicators=%S\n",
		r->Notify ? L"Notify" : L"Scan", r->AppName, r->ContentName, r->Session, r->ContentSize,
		(unsigned)r->Result, r->Verdict, r->Indicators);
	OutputDebugStringW(line);
#else
	UNREFERENCED_PARAMETER(r);
#endif
}

// TraceLoggingWrite needs a literal event name, so the two names are separate writes
#define AMSI_SCAN_FIELDS(r) \
	TraceLoggingKeyword(AMSI_KEYWORD_SCAN), \
	TraceLoggingWideString((r)->AppName, "AppName"), \
	TraceLoggingWideString((r)->ContentName, "ContentName"), \
	TraceLoggingHexUInt64((r)->Session, "Session"), \
	TraceLoggingUInt64((r)->ContentSize, "ContentSize"), \
	TraceLoggingString((r)->ContentSha256, "ContentSha256"), \
	TraceLoggingBool((r)->ContentRead, "ContentRead"), \
	TraceLoggingBool((r)->ContentTruncated, "ContentTruncated"), \
	TraceLoggingWideString((r)->Content, "Content"), \
	TraceLoggingString((r)->Indicators, "Indicators"), \
	TraceLoggingUInt32((UINT32)(r)->Result, "Result"), \
	TraceLoggingString((r)->Verdict, "Verdict")

VOID AmsiTraceScan(const AmsiScanRecord* r)
{
	const bool alert = r->Result >= AMSI_RESULT_DETECTED || r->Indicators[0] != '\0';
	if (r->Notify)
	{
		if (alert)
			TraceLoggingWrite(g_hAmsiProvider, "AmsiNotify", TraceLoggingLevel(WINEVENT_LEVEL_WARNING), AMSI_SCAN_FIELDS(r));
		else
			TraceLoggingWrite(g_hAmsiProvider, "AmsiNotify", TraceLoggingLevel(WINEVENT_LEVEL_INFO), AMSI_SCAN_FIELDS(r));
	}
	else
	{
		if (alert)
			TraceLoggingWrite(g_hAmsiProvider, "AmsiScan", TraceLoggingLevel(WINEVENT_LEVEL_WARNING), AMSI_SCAN_FIELDS(r));
		else
			TraceLoggingWrite(g_hAmsiProvider, "AmsiScan", TraceLoggingLevel(WINEVENT_LEVEL_INFO), AMSI_SCAN_FIELDS(r));
	}
	DebugScan(r);
}
