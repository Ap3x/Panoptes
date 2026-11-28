// Purpose: Panoptes AMSI provider (IAntimalwareProvider / IAntimalwareProvider2 from amsi.h).
//          For each scan it reads the content and its metadata from the IAmsiStream
//          (AMSI_ATTRIBUTE_APP_NAME, CONTENT_NAME, SESSION, CONTENT_SIZE, CONTENT_ADDRESS),
//          decides an AMSI_RESULT and reports both to PanoptesService over the "Panoptes.Amsi"
//          ETW provider. The behavioral rules in src/detector/rules/amsi.yaml match the events.
// Target:  Windows 10 22H2 (build 19045) x64/x86. Lab use only.
//
// Runs inside every process that uses AMSI, so it must never throw, crash or block for long:
// allocation failures fall back to "not read", and reads are capped at AMSI_MAX_READ.
#include "amsi_provider.h"
#include "amsi_trace.hpp"
#include <bcrypt.h>
#include <new>
#include <stdio.h>
#include <limits.h>
#include <string.h>
#include <wchar.h>

#pragma comment(lib, "bcrypt.lib")

LONG g_ObjectCount = 0;
LONG g_LockCount = 0;

// Content beyond this is neither hashed nor matched (AMSI buffers are scripts; .NET assembly
// loads are the largest, a few MB)
#define AMSI_MAX_READ (64ull * 1024 * 1024)
// Characters of content copied into the event. ETW events are limited to 64 KB in total
#define AMSI_PREVIEW_CHARS 4096
// Bytes shown as hex when the content is not UTF-16 text
#define AMSI_PREVIEW_HEX_BYTES 256

#pragma region Matching

struct Indicator
{
	const char* Pattern; // matched case-insensitively, as ASCII and as UTF-16LE
	bool Block;          // always detected (the test marker), rather than only with AmsiBlockIndicators
};

// High-signal strings seen in AMSI tampering and well-known offensive PowerShell. Kept short on
// purpose: anything broader belongs in a detector rule over the logged Content
static const Indicator g_Indicators[] = {
	{ PANOPTES_AMSI_TEST_MARKER, true },
	{ "AmsiUtils", false },
	{ "amsiInitFailed", false },
	{ "AmsiScanBuffer", false },
	{ "amsiContext", false },
	{ "Invoke-Mimikatz", false },
	{ "sekurlsa::", false },
};

static inline BYTE LowerAscii(BYTE c)
{
	return (c >= 'A' && c <= 'Z') ? (BYTE)(c + ('a' - 'A')) : c;
}

/// @brief Whether Pattern occurs in Data as single-byte text, or as UTF-16LE when Stride is 2.
static bool ContainsAscii(const BYTE* Data, SIZE_T Size, const char* Pattern, SIZE_T Stride)
{
	const SIZE_T length = strlen(Pattern);
	const SIZE_T span = length * Stride;
	if (length == 0 || Size < span)
	{
		return false;
	}
	const BYTE first = LowerAscii((BYTE)Pattern[0]);
	for (SIZE_T start = 0; start + span <= Size; start++)
	{
		if (LowerAscii(Data[start]) != first || (Stride == 2 && Data[start + 1] != 0))
		{
			continue;
		}
		SIZE_T i = 1;
		for (; i < length; i++)
		{
			const SIZE_T at = start + i * Stride;
			if (LowerAscii(Data[at]) != LowerAscii((BYTE)Pattern[i]) || (Stride == 2 && Data[at + 1] != 0))
			{
				break;
			}
		}
		if (i == length)
		{
			return true;
		}
	}
	return false;
}

AMSI_RESULT PanoptesAmsiEvaluate(const BYTE* Data, SIZE_T Size, BOOL BlockIndicators,
	char* Indicators, SIZE_T IndicatorsSize)
{
	if (IndicatorsSize > 0)
	{
		Indicators[0] = '\0';
	}
	if (Data == nullptr || Size == 0)
	{
		return AMSI_RESULT_NOT_DETECTED;
	}

	bool detected = false;
	for (const Indicator& indicator : g_Indicators)
	{
		if (!ContainsAscii(Data, Size, indicator.Pattern, 2) && !ContainsAscii(Data, Size, indicator.Pattern, 1))
		{
			continue;
		}
		if (indicator.Block || BlockIndicators)
		{
			detected = true;
		}
		if (IndicatorsSize > 0)
		{
			if (Indicators[0] != '\0')
			{
				strncat_s(Indicators, IndicatorsSize, ",", _TRUNCATE);
			}
			strncat_s(Indicators, IndicatorsSize, indicator.Pattern, _TRUNCATE);
		}
	}
	return detected ? AMSI_RESULT_DETECTED : AMSI_RESULT_NOT_DETECTED;
}

#pragma endregion

#pragma region Content helpers

/// @brief Hex SHA-256 of Data into Hex (65 chars). Empty on failure.
static void Sha256Hex(const BYTE* Data, SIZE_T Size, char Hex[65])
{
	Hex[0] = '\0';
	BYTE digest[32];
	// BCRYPT_SHA256_ALG_HANDLE is a pseudo-handle (Windows 10+), so no provider is opened
	if (Size > (SIZE_T)ULONG_MAX ||
		!BCRYPT_SUCCESS(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, (PUCHAR)Data, (ULONG)Size, digest, sizeof(digest))))
	{
		return;
	}
	for (int i = 0; i < 32; i++)
	{
		sprintf_s(Hex + i * 2, 3, "%02x", digest[i]);
	}
}

/// @brief Whether a buffer looks like UTF-16LE text: even length and most high bytes zero.
/// PowerShell, WSH and VBA all pass UTF-16 script text; .NET Assembly.Load passes raw PE bytes.
static bool LooksUtf16(const BYTE* Data, SIZE_T Size)
{
	if (Size < 2 || (Size % 2) != 0)
	{
		return false;
	}
	const SIZE_T sample = min(Size, (SIZE_T)4096) / 2;
	SIZE_T zeroHigh = 0;
	for (SIZE_T i = 0; i < sample; i++)
	{
		if (Data[i * 2 + 1] == 0)
		{
			zeroHigh++;
		}
	}
	return zeroHigh * 4 >= sample * 3;
}

/// @brief Fills Preview (AMSI_PREVIEW_CHARS + 1 chars) with printable text, or "hex:" and the
/// first bytes for binary content. Returns whether the content was cut short.
static BOOL MakePreview(const BYTE* Data, SIZE_T Size, wchar_t* Preview)
{
	Preview[0] = L'\0';
	if (Data == nullptr || Size == 0)
	{
		return FALSE;
	}
	if (LooksUtf16(Data, Size))
	{
		const wchar_t* text = (const wchar_t*)Data;
		const SIZE_T chars = Size / 2;
		const SIZE_T count = min(chars, (SIZE_T)AMSI_PREVIEW_CHARS);
		for (SIZE_T i = 0; i < count; i++)
		{
			wchar_t c = text[i];
			Preview[i] = (c < 0x20 && c != L'\r' && c != L'\n' && c != L'\t') ? L'.' : c;
		}
		Preview[count] = L'\0';
		return chars > count;
	}

	wcscpy_s(Preview, AMSI_PREVIEW_CHARS + 1, L"hex:");
	const SIZE_T count = min(Size, (SIZE_T)AMSI_PREVIEW_HEX_BYTES);
	for (SIZE_T i = 0; i < count; i++)
	{
		swprintf_s(Preview + 4 + i * 2, 3, L"%02x", Data[i]);
	}
	return Size > count;
}

/// @brief Reads a string attribute (APP_NAME, CONTENT_NAME) into Buffer, "" if absent.
static void GetStringAttribute(IAmsiStream* Stream, AMSI_ATTRIBUTE Attribute, wchar_t* Buffer, ULONG Chars)
{
	Buffer[0] = L'\0';
	ULONG returned = 0;
	if (SUCCEEDED(Stream->GetAttribute(Attribute, Chars * sizeof(wchar_t), (unsigned char*)Buffer, &returned)))
	{
		Buffer[Chars - 1] = L'\0';
	}
	else
	{
		// E_NOT_SUFFICIENT_BUFFER for a longer name: an empty name is better than a partial
		// one that could be mistaken for a different path
		Buffer[0] = L'\0';
	}
}

/// @brief Reads a numeric attribute. CONTENT_SIZE is a ULONGLONG; SESSION (HAMSISESSION) and
/// CONTENT_ADDRESS are pointer-sized, and amsi.dll requires the buffer to be exactly that size:
/// on x86 (build 19045) asking for 8 bytes fails, which loses the session and the content
static ULONGLONG GetNumberAttribute(IAmsiStream* Stream, AMSI_ATTRIBUTE Attribute)
{
	ULONG returned = 0;
	if (Attribute == AMSI_ATTRIBUTE_SESSION || Attribute == AMSI_ATTRIBUTE_CONTENT_ADDRESS)
	{
		ULONG_PTR pointer = 0;
		if (FAILED(Stream->GetAttribute(Attribute, sizeof(pointer), (unsigned char*)&pointer, &returned)))
		{
			return 0;
		}
		return pointer;
	}
	ULONGLONG value = 0;
	if (FAILED(Stream->GetAttribute(Attribute, sizeof(value), (unsigned char*)&value, &returned)))
	{
		return 0;
	}
	return value;
}

#pragma endregion

#pragma region COM object

PanoptesAmsiProvider::PanoptesAmsiProvider() : m_RefCount(1), m_BlockIndicators(FALSE)
{
	InterlockedIncrement(&g_ObjectCount);
	AmsiTraceInit();

	// RRF_SUBKEY_WOW6464KEY: the x86 DLL in WOW64 processes reads the same value as the x64 one
	DWORD block = 0;
	DWORD size = sizeof(block);
	if (RegGetValueW(HKEY_LOCAL_MACHINE, PANOPTES_REG_KEY, PANOPTES_AMSI_BLOCK_VALUE,
		RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, nullptr, &block, &size) == ERROR_SUCCESS)
	{
		m_BlockIndicators = block != 0;
	}
}

PanoptesAmsiProvider::~PanoptesAmsiProvider()
{
	InterlockedDecrement(&g_ObjectCount);
}

STDMETHODIMP PanoptesAmsiProvider::QueryInterface(REFIID riid, void** ppv)
{
	if (ppv == nullptr)
	{
		return E_POINTER;
	}
	if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, __uuidof(IAntimalwareProvider)) ||
		IsEqualIID(riid, __uuidof(IAntimalwareProvider2)))
	{
		*ppv = static_cast<IAntimalwareProvider2*>(this);
		AddRef();
		return S_OK;
	}
	*ppv = nullptr;
	return E_NOINTERFACE;
}

STDMETHODIMP_(ULONG) PanoptesAmsiProvider::AddRef()
{
	return (ULONG)InterlockedIncrement(&m_RefCount);
}

STDMETHODIMP_(ULONG) PanoptesAmsiProvider::Release()
{
	LONG count = InterlockedDecrement(&m_RefCount);
	if (count == 0)
	{
		delete this;
	}
	return (ULONG)count;
}

/// @brief Evaluates and reports one buffer; shared by Scan and Notify.
static AMSI_RESULT ReportContent(const BYTE* Data, SIZE_T Size, BOOL Read, ULONGLONG ContentSize,
	PCWSTR AppName, PCWSTR ContentName, ULONGLONG Session, BOOL BlockIndicators, BOOL Notify)
{
	char indicators[256];
	AMSI_RESULT result = PanoptesAmsiEvaluate(Data, Size, BlockIndicators, indicators, sizeof(indicators));

	char sha256[65];
	Sha256Hex(Data, Read ? Size : 0, sha256);
	if (!Read || Size < ContentSize)
	{
		sha256[0] = '\0'; // a hash of part of the content would not match anything else
	}

	wchar_t* preview = new (std::nothrow) wchar_t[AMSI_PREVIEW_CHARS + 1];
	wchar_t empty = L'\0';
	BOOL truncated = FALSE;
	if (preview != nullptr)
	{
		truncated = MakePreview(Data, Size, preview) || (Size < ContentSize);
	}

	AmsiScanRecord record{};
	record.AppName = AppName;
	record.ContentName = ContentName;
	record.Session = Session;
	record.ContentSize = ContentSize;
	record.Content = preview != nullptr ? preview : &empty;
	record.ContentTruncated = truncated;
	record.ContentRead = Read;
	record.ContentSha256 = sha256;
	record.Indicators = indicators;
	record.Result = result;
	record.Verdict = result >= AMSI_RESULT_DETECTED ? "detected" : (indicators[0] != '\0' ? "indicator" : "clean");
	record.Notify = Notify;
	AmsiTraceScan(&record);

	delete[] preview;
	return result;
}

STDMETHODIMP PanoptesAmsiProvider::Scan(IAmsiStream* stream, AMSI_RESULT* result)
{
	if (stream == nullptr || result == nullptr)
	{
		return E_INVALIDARG;
	}
	*result = AMSI_RESULT_NOT_DETECTED;

	wchar_t appName[512];
	wchar_t contentName[512];
	GetStringAttribute(stream, AMSI_ATTRIBUTE_APP_NAME, appName, ARRAYSIZE(appName));
	GetStringAttribute(stream, AMSI_ATTRIBUTE_CONTENT_NAME, contentName, ARRAYSIZE(contentName));
	const ULONGLONG session = GetNumberAttribute(stream, AMSI_ATTRIBUTE_SESSION);
	const ULONGLONG contentSize = GetNumberAttribute(stream, AMSI_ATTRIBUTE_CONTENT_SIZE);
	const ULONGLONG contentAddress = GetNumberAttribute(stream, AMSI_ATTRIBUTE_CONTENT_ADDRESS);

	const SIZE_T wanted = (SIZE_T)min(contentSize, AMSI_MAX_READ);
	const BYTE* data = nullptr;
	BYTE* copy = nullptr;
	SIZE_T size = 0;
	BOOL read = FALSE;

	if (contentAddress != 0 && wanted != 0)
	{
		// AmsiScanBuffer: the caller's buffer, valid for the duration of the scan
		data = (const BYTE*)(ULONG_PTR)contentAddress;
		size = wanted;
		read = TRUE;
	}
	else if (wanted != 0)
	{
		// Stream content (e.g. a file): read it through IAmsiStream::Read
		copy = new (std::nothrow) BYTE[wanted];
		if (copy != nullptr)
		{
			ULONGLONG position = 0;
			while (position < wanted)
			{
				ULONG chunk = (ULONG)min((ULONGLONG)(wanted - position), 1024ull * 1024);
				ULONG got = 0;
				if (FAILED(stream->Read(position, chunk, copy + position, &got)) || got == 0)
				{
					break;
				}
				position += got;
			}
			data = copy;
			size = (SIZE_T)position;
			read = size != 0;
		}
	}

	*result = ReportContent(data, size, read, contentSize, appName, contentName, session, m_BlockIndicators, FALSE);
	delete[] copy;
	return S_OK;
}

STDMETHODIMP_(void) PanoptesAmsiProvider::CloseSession(ULONGLONG session)
{
	// Not reported: PowerShell closes the same session value many times per run, so the events
	// were only noise. Scans already carry their Session
	UNREFERENCED_PARAMETER(session);
}

STDMETHODIMP PanoptesAmsiProvider::DisplayName(LPWSTR* displayName)
{
	if (displayName == nullptr)
	{
		return E_POINTER;
	}
	const SIZE_T bytes = sizeof(PANOPTES_AMSI_DISPLAY_NAME);
	*displayName = (LPWSTR)CoTaskMemAlloc(bytes);
	if (*displayName == nullptr)
	{
		return E_OUTOFMEMORY;
	}
	memcpy(*displayName, PANOPTES_AMSI_DISPLAY_NAME, bytes);
	return S_OK;
}

STDMETHODIMP PanoptesAmsiProvider::Notify(PVOID buffer, ULONG length, LPCWSTR contentName,
	LPCWSTR appName, AMSI_RESULT* pResult)
{
	if (pResult == nullptr)
	{
		return E_INVALIDARG;
	}
	*pResult = ReportContent((const BYTE*)buffer, buffer != nullptr ? length : 0, buffer != nullptr,
		length, appName != nullptr ? appName : L"", contentName != nullptr ? contentName : L"", 0,
		m_BlockIndicators, TRUE);
	return S_OK;
}

#pragma endregion
