# Panoptes Endpoint Detection and Response

<p align="center">
<img width="50%" src="assets/icons/original.jpg" alt="Panoptes Logo"/><br />
</p>

## Overview

Panoptes is an Endpoint Detection and Response (EDR) system designed for educational purposes to understand Windows Kernel Drivers, ETW, and Windows system interactions. **This is not intended for production use.**

## Demo

[Link to video](https://youtu.be/U_L-zY7IxYM)

## Features

- Kernel driver with process, image load and file system minifilter callbacks ([details](src/driver/README.md))
- Kernel-level DLL injection using a kernel Asynchronous Procedure Call (kAPC)
- Userland ntdll hooks for code injection and process tampering techniques ([details](src/hook/README.md))
- Behavioral detection: a Go rule engine matches sequences of events (injection, process hollowing, tampering, suspicious command lines and 187 LOLBAS techniques) as they stream from the service, and can kill or quarantine the process ([details](src/detector/README.md))
- Static analysis using Yara-X with custom rules, and Authenticode signature verification using WinVerifyTrust ([details](src/extensibility/README.md))
- Machine-learning static analysis (optional, `BUILD_ML`): PanoptesML scores PE files with a neural network trained on [EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024), run with ONNX Runtime. The model is encrypted inside the DLL, and the Go tools to train, evaluate and test it are included ([details](src/extensibility/README.md#panoptesml))
- Fault-isolated scanning: each scanning module runs in its own container process
- Persistent storage using RocksDB, so files already scanned are not scanned again
- JSON (NDJSON) logs compatible with ELK, [HELK](https://github.com/Cyb3rWard0g/HELK), and other SIEM solutions, and a [terminal log viewer](tools/README.md)
- Self-describing, redacted telemetry bundles (zip) to record a test on one machine and tune rules and detections against it on another ([details](src/detector/tools/bundle/README.md))
- JSON configuration file with a built-in linter
- Right-click context menu integration and a command-line interface for scanning
- MSI installer for easy installation and removal
- Unit tests for the Yara module, the linter, the service, the detector and its rules, the ML tools, and every hooked API

## About the Name

Panoptes, meaning "all-seeing," comes from Greek mythology. Argus Panoptes was a giant with a hundred eyes who served as a guardian to the Greek Gods. [Learn more about Argus Panoptes](https://en.wikipedia.org/wiki/Argus_Panoptes)

## Architecture

Panoptes is designed with flexibility in mind, allowing users to customize deployment through a JSON configuration file. Panoptes is also packaged using [Wix Toolset](https://www.firegiant.com/wixtoolset/) MSI file for easy installation and uninstallation.

<p align="center">
<img width="90%" src="assets/diagrams/EDR_Overview.gif" alt="EDR Architecture Overview"/><br />
</p>

The driver and the hook DLL only produce events; `PanoptesService` does all of the logging and decides what to scan. `PanoptesDetector` watches the service's events for attack behavior and reports what it finds back to the service, which decides how to respond. Each component's folder has a README with the details.

| Component | Role |
|-----------|------|
| [Kernel driver](src/driver/README.md) (`Panoptes.sys`) | Process, image load and file system minifilter callbacks. Injects the hook DLL into new processes. |
| [Hook DLL](src/hook/README.md) (`PanoptesDLLx64.dll`, `PanoptesDLLx86.dll`) | Hooks ntdll inside each injected process to catch code injection and process tampering. |
| [`PanoptesService`](src/service/README.md) | Collects the driver's and the hooks' events, writes the log, queues scans, quarantines detections and shows tray notifications. Reads the [configuration](src/service/README.md#configuration). |
| [`PanoptesDetector`](src/detector/README.md) | Matches behavioral rules (`rules\*.yaml`) against the event stream and reports detections to the service, which logs them, shows a notification and, with `EnforceDetectionActions`, kills or quarantines the process. The service starts it. |
| [Containers](src/container/README.md) and [extensibility modules](src/extensibility/README.md) | Scan files for the service, each module in its own process. `PanoptesYara` is the core module; `PanoptesML` (optional) adds an ML verdict. Every file the service scans goes to each running module, and their results are stored together. |
| [Scanners](src/scanner/README.md) | `PanoptesScan` (right-click menu) and `PanoptesScanCLI` ask the service to scan a file. |
| [Linter](src/linter/README.md) | Checks a configuration file. |
| [Tools](tools/README.md) | A terminal UI for browsing logs by process. |

How the components talk:
- **Driver to service:** the driver's device object, `\\.\Panoptes`. The service keeps `IOCTL_PANOPTES_GET_EVENT` requests pending and the driver completes them with events (inverted call). The service configures the driver through IOCTLs on the same device.
- **Hook DLL to service:** ETW. Each injected process writes to the `Panoptes.Hook` TraceLogging provider, which the service consumes through a real-time session.
- **Service, containers, scanners and detector:** gRPC (`proto/src/panoptes.proto`), on a port the service publishes in the registry. The detector subscribes to the service's events (`SubscribeEvents`) and sends back detections (`ReportDetection`); the service only accepts both from `PanoptesDetector.exe` in its own folder.

Every event ends up in one log, `C:\ProgramData\Panoptes\Logs\pano.log`, one JSON object per line, including a `Detection` event for each detection and what the service did about it. The detector also keeps its own record, `detection.log`, with the events that matched. Both rotate at 5 MB. Created and modified PE files are scanned once their writes settle.

## Installation

1. Download the MSI installer from the Releases page
2. To use the Panoptes Kernel Driver ensure that testsigning is enabled using the following command:
   ```powershell
   bcdedit /set TESTSIGNING ON
   ```
   Then restart your system
3. Run the MSI installer
4. Place compiled Yara-X rules (`rules.pkg`) in `C:\Program Files\Panoptes\` (see [compiling custom rules](src/extensibility/README.md#panoptesyara))
5. Start `PanoptesService.exe` as Administrator. It starts the driver, the containers and `PanoptesDetector.exe`, which loads the behavioral rules from `C:\Program Files\Panoptes\rules\`
6. Optionally set `"EnforceDetectionActions": true` in `C:\ProgramData\Panoptes\Panoptes.config` to let `kill` and `quarantine` rules act; without it every detection only alerts

## Usage

- Right-click files and choose **Scan with Panoptes**, or use `PanoptesScanCLI.exe -file <file>` ([scanners](src/scanner/README.md)). The file is scanned by YARA and, when installed, PanoptesML; the CLI waits for both and prints the combined result
- Monitor tray notifications for detections
- Check quarantine folder: `C:\ProgramData\Panoptes\Quarantine`
- Review behavioral detections in `C:\ProgramData\Panoptes\Logs\detection.log`, or test rules offline by replaying a log with a Debug build or `go run` (the installed Release exe runs without a console and prints nothing; see the [detector README](src/detector/README.md#rule-development-without-the-service)):
  ```powershell
  cd src/detector
  go run ./src -rules rules -replay C:\ProgramData\Panoptes\Logs\pano.log
  ```
- Share a capture for rule and detection tuning: `tools\PanoptesBundle.exe record` (elevated, on a test machine) writes a zip with the events, the detections, the rules and configuration in use and a manifest of the Panoptes and OS build, capture window, event schema and counts, with secrets redacted. The developer replays it against their rules ([details](src/detector/tools/bundle/README.md)):
  ```powershell
  & "C:\Program Files\Panoptes\tools\PanoptesBundle.exe" record -note "what was run" -- C:\samples\test.exe
  cd src/detector
  go run ./tools/bundle replay -rules rules panoptes-telemetry-20261129T140000Z.zip
  ```
- View logs in `C:\ProgramData\Panoptes\Logs`, or browse them by process with the [log viewer TUI](tools/README.md):
  ```powershell
  pip install textual
  python tools/pano_tui.py C:\ProgramData\Panoptes\Logs\pano.log
  ```

## Development Setup

### Prerequisites

- [Visual Studio 2026](https://visualstudio.microsoft.com/) with C++ desktop development workload
- [vcpkg](https://vcpkg.io/en/) (included with Visual Studio or standalone)
- [Windows Driver Kit (WDK)](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk) (for kernel driver builds)
- [Go](https://go.dev/dl) (for the detector, `winget install GoLang.Go`; or configure with `-DBUILD_DETECTOR=OFF`). PanoptesML also needs it, to encrypt its model into the DLL
- Test signing enabled (for driver development)
- Virtual Machine configured for Windows Kernel Debugging using WinDbg

Set the `VCPKG_ROOT` environment variable to your vcpkg installation:
```powershell
# If installed with Visual Studio
$env:VCPKG_ROOT = "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\vcpkg"

# Or set it permanently
[System.Environment]::SetEnvironmentVariable("VCPKG_ROOT", "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\vcpkg", "User")
```

For kernel development environment setup, see:
- [Ap3x/Windows-Kernel-Development-Infrastructure](https://github.com/Ap3x/Windows-Kernel-Development-Infrastructure)
- [Microsoft WDK Installation Guide](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk)

### Building with CMake

The project uses a single CMake preset with the Visual Studio multi-config generator. You configure once and choose Debug/Release at build time.

#### Configure
```powershell
cmake --preset default
```

#### Build
```powershell
# Debug build (with debug symbols for your code)
cmake --build build/default --config Debug

# Release build (optimized)
cmake --build build/default --config Release
```

#### Build the Kernel Driver
```powershell
cmake --preset default -DBUILD_DRIVER=ON
cmake --build build/default --config Debug --target PanoptesDriver
```

#### Build and Run Tests
```powershell
cmake --preset tests
cmake --build --preset tests --config Debug
```

```powershell
cd bin/Debug/tests
./Test_PanoptesYara.exe
./Test_Linter.exe
./Test_Service.exe
```

The detector's tests, including every shipped rule, run with Go, as do the PanoptesML tools' (feature extraction, training, model export and encryption):

```powershell
cd src/detector
go test ./...
cd ../extensibility/PanoptesML/tools
go test ./...
```

Each hooked API also has a test for both architectures, e.g. `Test_NtWriteVirtualMemoryx64.exe` and `Test_NtWriteVirtualMemoryx86.exe`. They only test anything in Debug builds; see the [hook README](src/hook/README.md#tests) for how they work, how to debug them, and how to run them on a KDNET target.

### CMake Build Options

The following options can be passed during configuration with `-D`:

| Option | Default | Description |
|--------|---------|-------------|
| `BUILD_DRIVER` | OFF | Build the kernel driver package (requires WDK) |
| `BUILD_DETECTOR` | ON | Build `PanoptesDetector` and copy its rules to `bin/<config>/rules` (requires Go) |
| `BUILD_ML` | OFF | Build the PanoptesML module into `bin/<config>/ext`, with the model from `assets/ml/model.onnx` encrypted inside it (requires Go). Its own vcpkg sub-build compiles ONNX Runtime the first time, which takes a while; see [building PanoptesML](src/extensibility/README.md#building) |
| `PANOPTES_ML_EMBED_MODEL` | ON | With `BUILD_ML`: embed the model encrypted in the DLL. `OFF` ships `model.onnx` next to it unencrypted |
| `BUILD_GRPC` | ON | Generate gRPC code from protobuf definitions |
| `BUILD_TESTS` | OFF | Build the unit tests into `bin/<config>/tests` (enabled by the `tests` preset) |
| `BUILD_DOC` | OFF | Build Doxygen documentation |
| `BUILD_WIX_INSTALLER` | OFF | Build the Wix MSI installer package |

Example with multiple options:
```powershell
cmake --preset default -DBUILD_DRIVER=ON -DBUILD_DOC=ON
cmake --build build/default --config Release
```

#### Building the MSI Installer

The MSI installer requires the WDK (for the driver), Go (for the detector) and the [WiX Toolset v5](https://wixtoolset.org/) CLI:

```powershell
dotnet tool install --global wix --version 5.0.2
```

The required WiX extensions (`WixToolset.UI.wixext`, `WixToolset.Util.wixext`) are installed automatically during CMake configuration. Then configure and build with the `installer` preset, which enables `BUILD_DRIVER` and `BUILD_WIX_INSTALLER` and builds every packaged binary in Release:

```powershell
cmake --preset installer
cmake --build --preset installer
```

In VS Code, select the **MSI Installer** configure preset and the **MSI Installer (Release)** build preset in the CMake Tools status bar, then run **CMake: Build**.

The MSI will be output to `bin/Release/installer/PanoptesInstaller.msi`. It includes PanoptesML (`ext\PanoptesML.dll`) when the build is configured with `-DBUILD_ML=ON`, e.g. `cmake --preset installer -DBUILD_ML=ON`.

## Screenshots of Panoptes Features
### Scanning and Detecting Malicious Activity Notification

<p align="center" >
<img width="40%" src="assets/screenshots/traynotification.png"/><br />
</p>

<p align="center" >
<img width="40%" src="assets/screenshots/contextmenu.png"/><br />
</p>

### MSI Installer 

<p align="center" >
<img width="40%" src="assets/screenshots/welcomeinstaller.png"/><br />
</p>


<p align="center" >
<img width="40%" src="assets/screenshots/eula.png"/><br />
</p>

<p align="center" >
<img width="40%" src="assets/screenshots/customactioninstaller.png"/><br />
</p>

### Installed Locations

<p align="center" >
<img width="60%" src="assets/screenshots/installfolder.png"/><br />
</p>


<p align="center" >
<img width="60%" src="assets/screenshots/driverinstallfolder.png"/><br />
</p>

### Easily Uninstall in App and Programs Menu in Settings

<p align="center" >
<img width="50%" src="assets/screenshots/appfeatures.png"/><br />
</p>

## Roadmap

- [ ] Component-specific documentation
- [ ] Add more NTDLL hooks for monitoring

## Future Plans

### PanoptesLite

A lighter, driver-less edition of Panoptes. Instead of the kernel driver, PanoptesLite would collect its telemetry only from ETW providers (for example `Microsoft-Windows-Kernel-Process` and `Microsoft-Windows-Kernel-File`), while still using the same extensibility (Yara) containers for scanning. This makes it installable where loading a kernel driver isn't possible or wanted, at the cost of the visibility and enforcement the driver provides.

## References

- [Kernel Callback Functions](https://codemachine.com/articles/kernel_callback_functions.html)
- [EDR Kernel Callbacks](https://pre.empt.blog/2023/maelstrom-5-edr-kernel-callbacks-hooks-and-call-stacks)
- [Windows EDR Telemetry](https://www.edr-telemetry.com/windows)
- [ETW Events Overview](https://artefacts.help/windows_etw_overview.html)
- [Windows Security Event IDs](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/default.aspx)
- [LOL Drivers Yara Rules](https://github.com/magicsword-io/LOLDrivers/tree/main/detections/yara)
- [Installing Test Certifications](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/installing-test-certificates)
- [EQL sequences](https://www.elastic.co/guide/en/elasticsearch/reference/current/eql-syntax.html#eql-sequences): the model for the detector's `sequence by` rules
- [LOLBAS Project](https://github.com/LOLBAS-Project/LOLBAS): source of the generated behavioral rules in `src/detector/rules/lolbas.yaml`

## License

Panoptes is licensed under the [GNU General Public License v3.0](LICENSE).
