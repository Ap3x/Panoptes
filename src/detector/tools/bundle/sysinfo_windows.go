package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// osInfo is the build a capture was taken on. Driver behavior (callback order, which
// operations reach the minifilter, structure layouts) depends on it, so a kernel developer
// needs it to reproduce or explain an event.
func osInfo() map[string]any {
	info := map[string]any{"arch": runtime.GOARCH}
	v := windows.RtlGetVersion()
	info["version"] = fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
	info["build"] = v.BuildNumber
	if v.ProductType == 1 {
		info["product_type"] = "workstation"
	} else {
		info["product_type"] = "server"
	}

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		defer k.Close()
		for _, name := range []string{"ProductName", "DisplayVersion", "EditionID", "BuildLabEx", "CurrentBuild"} {
			if s, _, err := k.GetStringValue(name); err == nil {
				info[name] = s
			}
		}
		if ubr, _, err := k.GetIntegerValue("UBR"); err == nil {
			info["UBR"] = ubr
			info["full_build"] = fmt.Sprintf("%d.%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber, ubr)
		}
	}
	info["code_integrity"] = codeIntegrity()
	return info
}

// SYSTEM_CODEINTEGRITY_INFORMATION and its CODEINTEGRITY_OPTION_* flags (ntddk.h)
type systemCodeIntegrityInformation struct {
	Length               uint32
	CodeIntegrityOptions uint32
}

// codeIntegrity says whether test signing, kernel debugging and HVCI were on, the settings
// that decide whether a test-signed Panoptes.sys loads and which kernel patching it may meet.
func codeIntegrity() map[string]any {
	ci := systemCodeIntegrityInformation{Length: uint32(unsafe.Sizeof(systemCodeIntegrityInformation{}))}
	var ret uint32
	if err := windows.NtQuerySystemInformation(windows.SystemCodeIntegrityInformation,
		unsafe.Pointer(&ci), ci.Length, &ret); err != nil {
		return map[string]any{"error": err.Error()}
	}
	o := ci.CodeIntegrityOptions
	return map[string]any{
		"options":          fmt.Sprintf("0x%x", o),
		"enabled":          o&0x01 != 0,   // CODEINTEGRITY_OPTION_ENABLED
		"test_signing":     o&0x02 != 0,   // CODEINTEGRITY_OPTION_TESTSIGN
		"debug_mode":       o&0x80 != 0,   // CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED
		"hvci_kmci":        o&0x400 != 0,  // CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED
		"hvci_kmci_strict": o&0x1000 != 0, // CODEINTEGRITY_OPTION_HVCI_KMCI_STRICTMODE_ENABLED
	}
}

// computerAndDomain are the names the redactor replaces with HOST and DOMAIN.
func computerAndDomain() (string, string) {
	host, _ := os.Hostname()
	if n, err := windowsComputerName(); err == nil {
		host = n
	}
	return host, os.Getenv("USERDOMAIN")
}

func windowsComputerName() (string, error) {
	buf := make([]uint16, windows.MAX_COMPUTERNAME_LENGTH+1)
	n := uint32(len(buf))
	if err := windows.GetComputerName(&buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// fileInfo describes one installed Panoptes binary: its version resource and SHA-256, so the
// developer can match the bundle to a build and its PDBs.
func fileInfo(path string) map[string]any {
	info := map[string]any{"name": filepath.Base(path)}
	f, err := os.Open(path)
	if err != nil {
		info["error"] = "not found"
		return info
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		info["error"] = err.Error()
		return info
	}
	info["bytes"] = n
	info["sha256"] = hex.EncodeToString(h.Sum(nil))
	if st, err := f.Stat(); err == nil {
		info["modified_utc"] = st.ModTime().UTC().Format("2006-01-02T15:04:05Z")
	}
	if v, ok := fileVersion(path); ok {
		info["file_version"] = v
	}
	return info
}

func fileVersion(path string) (string, bool) {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return "", false
	}
	buf := make([]byte, size)
	if windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])) != nil {
		return "", false
	}
	var fixed *windows.VS_FIXEDFILEINFO
	var n uint32
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\`, unsafe.Pointer(&fixed), &n) != nil || fixed == nil {
		return "", false
	}
	return fmt.Sprintf("%d.%d.%d.%d", fixed.FileVersionMS>>16, fixed.FileVersionMS&0xffff,
		fixed.FileVersionLS>>16, fixed.FileVersionLS&0xffff), true
}

// driverService is the state of the Panoptes minifilter service (Panoptes.inf installs it as
// "Panoptes"), read from the registry and the service manager without needing elevation.
func driverService() map[string]any {
	info := map[string]any{"name": "Panoptes"}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Panoptes`, registry.QUERY_VALUE); err == nil {
		if s, _, err := k.GetStringValue("ImagePath"); err == nil {
			info["image_path"] = s
		}
		if t, _, err := k.GetIntegerValue("Start"); err == nil {
			info["start_type"] = t
		}
		k.Close()
	} else {
		info["installed"] = false
		return info
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Panoptes\Instances\Panoptes Instance`, registry.QUERY_VALUE); err == nil {
		if s, _, err := k.GetStringValue("Altitude"); err == nil {
			info["altitude"] = s
		}
		k.Close()
	}
	info["installed"] = true
	info["state"] = serviceState("Panoptes")
	return info
}

func serviceState(name string) string {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "unknown"
	}
	defer windows.CloseServiceHandle(scm)
	n, _ := windows.UTF16PtrFromString(name)
	svc, err := windows.OpenService(scm, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return "unknown"
	}
	defer windows.CloseServiceHandle(svc)
	var st windows.SERVICE_STATUS
	if windows.QueryServiceStatus(svc, &st) != nil {
		return "unknown"
	}
	switch st.CurrentState {
	case windows.SERVICE_RUNNING:
		return "running"
	case windows.SERVICE_STOPPED:
		return "stopped"
	case windows.SERVICE_START_PENDING:
		return "start_pending"
	case windows.SERVICE_STOP_PENDING:
		return "stop_pending"
	}
	return fmt.Sprintf("state_%d", st.CurrentState)
}
