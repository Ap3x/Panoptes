// Purpose: Declares the "Panoptes.Amsi" ETW TraceLogging provider that the AMSI provider DLL
//          uses to report every scan to PanoptesService, the same way the hook DLL reports
//          through "Panoptes.Hook" (see src/hook/include/hook_trace.hpp).
// Target:  Windows 10 22H2 (build 19045) x64/x86. Lab use only; Panoptes is an educational EDR.
#pragma once
#include <Windows.h>
#include <amsi.h>

// {521C923C-32B7-4B05-A149-9540D657489A}. Must match AmsiProviderGuid in
// src/service/src/hook_events.cpp
#define AMSI_TRACE_PROVIDER_NAME "Panoptes.Amsi"

// Same keyword value as the hook provider, so the service enables both the same way
#define AMSI_KEYWORD_SCAN 0x1

/// @brief What one scan saw and decided. Filled by the provider, written by AmsiTraceScan.
struct AmsiScanRecord
{
	PCWSTR AppName;          // AMSI_ATTRIBUTE_APP_NAME, e.g. "PowerShell_C:\...\powershell.exe_10.0..."
	PCWSTR ContentName;      // AMSI_ATTRIBUTE_CONTENT_NAME, the script path, or empty
	ULONGLONG Session;       // AMSI_ATTRIBUTE_SESSION (HAMSISESSION value), 0 if none
	ULONGLONG ContentSize;   // AMSI_ATTRIBUTE_CONTENT_SIZE
	PCWSTR Content;          // Printable preview of the content (UTF-16 text or hex), NUL-terminated
	BOOL ContentTruncated;   // The preview is shorter than the content
	BOOL ContentRead;        // FALSE when the content could not be read at all
	PCSTR ContentSha256;     // Hex SHA-256 of the full content, or "" if it could not be read
	PCSTR Indicators;        // Comma-separated indicator names that matched, or ""
	AMSI_RESULT Result;      // What the provider returned to amsi.dll
	PCSTR Verdict;           // "clean", "indicator" or "detected"
	BOOL Notify;             // TRUE: from IAntimalwareProvider2::Notify, not Scan
};

VOID AmsiTraceInit();
VOID AmsiTraceUninit();

/// @brief Writes an "AmsiScan" event (or "AmsiNotify" when Record->Notify). Clean scans are
/// written at informational level, indicators and detections at warning level.
VOID AmsiTraceScan(const AmsiScanRecord* Record);
