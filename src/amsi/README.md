# Panoptes AMSI Provider (`PanoptesAmsix64.dll`, `PanoptesAmsix86.dll`)

An in-process COM server that implements the Antimalware Scan Interface provider interfaces, `IAntimalwareProvider` and `IAntimalwareProvider2` (`amsi.h`). After registration, `amsi.dll` loads it into every process that calls `AmsiInitialize`, such as PowerShell, Windows Script Host (JScript/VBScript), Office VBA and .NET `Assembly.Load`. It then hands the provider each buffer the host asks it to scan. The provider decides an `AMSI_RESULT` and reports the scan to [`PanoptesService`](../service/README.md) over ETW, the same way the [hook DLL](../hook/README.md) reports its events. The scans end up in `pano.log` and in the [detector](../detector/README.md)'s event stream. Lab use only. The target build is Windows 10 22H2 (19045).

## How it fits

```
AMSI host (powershell.exe, cscript.exe, ...)
  AmsiScanBuffer / AmsiScanString
    amsi.dll  -> each provider in HKLM\SOFTWARE\Microsoft\AMSI\Providers, in key order
      PanoptesAmsi<arch>.dll  IAntimalwareProvider::Scan(IAmsiStream*, AMSI_RESULT*)
        TraceLoggingWrite "Panoptes.Amsi" {521C923C-32B7-4B05-A149-9540D657489A}
          PanoptesService real-time session "Panoptes Hook Trace" (src/service/src/hook_events.cpp)
            pano.log  {"Event":"AmsiScan","Source":"Amsi",...}  -> PanoptesDetector (rules/amsi.yaml)
```

- The CLSID is `{08D736B9-8E2F-4BF1-BDE9-D3C10F371D92}`. Its leading `0` is deliberate. `amsi.dll` calls providers in registry key order and stops at the first one that returns a malware result. Sorting before Defender (`{2781761E-...}`) lets Panoptes log content that Defender would block.
- The service enables `Panoptes.Amsi` in its existing hook session at informational level with keyword `0x1`. As with hook events, `PID`, `TID`, `Image` and `Time` come from the ETW header and the service. Payload fields that collide with those names get a `Payload` prefix.

## What it reads (amsi.h, SDK 10.0.26100)

| Source | Used for |
|--------|----------|
| `IAntimalwareProvider::Scan(IAmsiStream*, AMSI_RESULT*)` | every scan |
| `IAntimalwareProvider::CloseSession(ULONGLONG)` | ignored (PowerShell closes the same session value many times) |
| `IAntimalwareProvider::DisplayName(LPWSTR*)` | `"Panoptes AMSI Provider"` |
| `IAntimalwareProvider2::Notify(PVOID, ULONG, LPCWSTR contentName, LPCWSTR appName, AMSI_RESULT*)` | `AmsiNotify` events. amsi.dll 10.0.19041.4355 on 19045 does **not** export `AmsiNotifyOperation`, so nothing calls this on the target build. It is only exercised by the test |
| `AMSI_ATTRIBUTE_APP_NAME` | `AppName`, e.g. `PowerShell_C:\Windows\System32\...\powershell.exe_10.0.19041.1`, `JScript`, `VBScript` |
| `AMSI_ATTRIBUTE_CONTENT_NAME` | `ContentName` (script path, or empty) |
| `AMSI_ATTRIBUTE_SESSION` | `Session` (pointer-sized, see gotchas) |
| `AMSI_ATTRIBUTE_CONTENT_SIZE` | `ContentSize` |
| `AMSI_ATTRIBUTE_CONTENT_ADDRESS` / `IAmsiStream::Read` | the content: the address for buffer scans, `Read` otherwise (capped at 64 MB) |

## Events

`AmsiScan` (and `AmsiNotify`) carry `AppName`, `ContentName`, `Session`, `ContentSize`, `ContentSha256`, `ContentRead`, `ContentTruncated`, `Content`, `Indicators`, `Result` and `Verdict`:

- **`Content`** holds the first 4096 characters of UTF-16 text, or `hex:` followed by the first 256 bytes for binary content (for example a PE passed to `Assembly.Load`).
- **`ContentSha256`** is the hash of the full content. It is empty when the content couldn't be read in full.
- **`Verdict`** is one of `clean`, `indicator` or `detected`.
- **`Result`** is the `AMSI_RESULT` that was returned: `1` = `AMSI_RESULT_NOT_DETECTED`, `32768` = `AMSI_RESULT_DETECTED`.

Clean scans are informational events. Indicators and detections are warning-level events.

## Verdicts

- Content containing `PanoptesAmsiTestSample-8f3c2a71`, as ASCII or UTF-16 and in any case, always gets `AMSI_RESULT_DETECTED`. This is Panoptes's own test sample, so a block during validation can only come from this provider. Scripts that use it should build it by concatenation.
- These indicators are reported (`Verdict: indicator`) but not blocked: `AmsiUtils`, `amsiInitFailed`, `AmsiScanBuffer`, `amsiContext`, `Invoke-Mimikatz` and `sekurlsa::`. To block them as well, set `HKLM\SOFTWARE\Panoptes` `AmsiBlockIndicators` (DWORD) to `1`. The value is read when a host creates the provider.
- Everything else gets `AMSI_RESULT_NOT_DETECTED`. Broader logic belongs in detector rules over the logged `Content`. [`rules/amsi.yaml`](../detector/rules/amsi.yaml) ships `amsi_content_blocked`, `amsi_tamper_or_offensive_content` and `amsi_indicator_then_more_content`.

## Build, install, remove

The main project builds it (`BUILD_AMSI`, on by default). It needs only the Windows SDK, with no vcpkg packages. The x86 DLL comes from a Win32 sub-build of this folder:

```powershell
cmake --preset default
cmake --build build/default --config Debug --target PanoptesAmsix64 PanoptesAmsix86 Test_PanoptesAmsix64
# bin\Debug\PanoptesAmsix64.dll, bin\Debug\PanoptesAmsix86.dll, bin\Debug\tests\Test_PanoptesAmsi{x64,x86}.exe
```

The Debug `TargetPackage` copies the DLLs next to the hook DLLs in `C:\Program Files\Panoptes`, and its `install.ps1` registers them. To install by hand, run this from an elevated prompt (each DLL with the `regsvr32` of its own bitness):

```powershell
& "$env:windir\System32\regsvr32.exe" "C:\Program Files\Panoptes\PanoptesAmsix64.dll"
& "$env:windir\SysWOW64\regsvr32.exe" "C:\Program Files\Panoptes\PanoptesAmsix86.dll"
# remove: the same with /u
```

`DllRegisterServer` writes `HKLM\SOFTWARE\Classes\CLSID\{08D736B9-...}\InprocServer32` (`ThreadingModel=Both`) and `HKLM\SOFTWARE\Microsoft\AMSI\Providers\{08D736B9-...}` in the DLL's own registry view (`WOW6432Node` for x86). `DllUnregisterServer` deletes both keys. Only processes started after registration load the provider. A process that already loaded it keeps the DLL mapped, so updating the file needs the rename trick `install.ps1` uses.

## Tests

- `Test_PanoptesAmsi<arch>.exe` loads `..\PanoptesAmsi<arch>.dll` directly and drives `Scan`, `Notify` and `DisplayName` with an in-memory `IAmsiStream`. This needs no registration. With `--amsi` it also calls `AmsiInitialize` and `AmsiScanBuffer` through the system `amsi.dll`, and checks that the provider's `AMSI_RESULT_DETECTED` reaches the caller. It reports SKIPPED if the provider isn't registered.
- `test\validate-amsi.ps1` is the end-to-end check on a lab machine. Run it elevated with the service running. It drives 64- and 32-bit PowerShell, JScript `eval`, VBScript `Execute` and both tests. It checks that exactly the marker cases are blocked and that each host's detection reached `pano*.log`. `-Register` and `-Unregister` manage the registration, and `-DllDir` points at the DLLs.

## Gotchas and constraints (build 19045)

- **Pointer-sized attributes:** `AMSI_ATTRIBUTE_SESSION` and `AMSI_ATTRIBUTE_CONTENT_ADDRESS` must be requested with a buffer of exactly `sizeof(PVOID)`. x86 amsi.dll fails an 8-byte request, which loses both the session and the content.
- **WSH only scans dynamic code:** `cscript` and `wscript` load amsi.dll and the provider, but only code passed to JScript `eval` or VBScript `Execute`/`ExecuteGlobal` is scanned. A marker in the top-level script text isn't scanned. A blocked script prints `... runtime error: This script contains malicious content and has been blocked by your antivirus software.` and `cscript` still exits 0.
- **Signing:** `HKLM\SOFTWARE\Microsoft\AMSI\FeatureBits` is `1` on the lab machines, so amsi.dll doesn't require providers to be Authenticode signed. Setting it to `2` turns on the signature check, and then an unsigned or test-signed DLL is skipped. The `TargetPackage` signs the DLLs with the driver's test certificate.
- **PPL:** amsi.dll loads providers in-process, so a protected (PPL) host would only load a DLL signed at its signature level. None of the hosts tested here (PowerShell, WSH) are protected, and no signing or PPL failure was hit (inferred limits; not exercised).
- **Volume:** PowerShell scans every script block and the module manifests it imports, so an interactive session produces a steady stream of `AmsiScan` events. Content is capped at 4096 characters per event.
- **Self-noise:** `validate-amsi.ps1` itself contains the indicator `amsiInitFailed`, so running it produces an `indicator` event for its own script.
- **Office VBA:** VBA sends its runtime log to AMSI on trigger calls. It wasn't tested, because the lab machines have no Office.
