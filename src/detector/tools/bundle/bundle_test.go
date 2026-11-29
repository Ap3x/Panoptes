package main

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const shippedRules = "../../rules"

func logTime(t time.Time) string { return t.UTC().Format("2006/01/02 15:04:05.000") }

func writeLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fixture writes a pano.log rotated into two files and a detection.log. The window starts at
// base. A victim process is created before the window (so it is context) and an APC is queued
// to it inside the window, which early_bird_apc only matches with the context included.
func fixture(t *testing.T) (logs string, base time.Time) {
	t.Helper()
	logs = t.TempDir()
	base = time.Date(2026, 11, 29, 14, 0, 0, 0, time.UTC)
	ev := func(seq int, at time.Duration, body string) string {
		return fmt.Sprintf(`{"Event":%s,"Seq":%d,"Time":"%s"}`, body, 1764424800000000+seq, logTime(base.Add(at)))
	}
	writeLines(t, filepath.Join(logs, "pano.log"),
		ev(1, -2*time.Hour, `"ProcessCreated","PID":100,"ParentPID":4,"Image":"\\??\\C:\\old.exe","CommandLine":"old.exe"`),
		ev(2, -90*time.Minute, `"ProcessTerminated","PID":100`), // exited: not context
		ev(3, -1500*time.Millisecond, `"ProcessCreated","PID":2000,"ParentPID":1000,"Image":"\\??\\C:\\Windows\\System32\\notepad.exe","CommandLine":"notepad.exe C:\\Users\\Alice\\a.txt"`),
		ev(4, -time.Second, `"ProcessCreated","PID":3000,"ParentPID":4,"Image":"\\??\\C:\\x.exe","CommandLine":"x.exe"`), // not named by the window
	)
	writeLines(t, filepath.Join(logs, "pano1.log"),
		ev(5, 200*time.Millisecond, `"ProcessCreated","PID":1000,"ParentPID":4,"Image":"\\??\\C:\\Users\\Alice\\loader.exe","CommandLine":"loader.exe --password=Hunter2 --target notepad"`),
		ev(6, 500*time.Millisecond, `"ApcQueued","Source":"Hook","PID":1000,"TID":1,"Image":"\\??\\C:\\Users\\Alice\\loader.exe","TargetProcessId":2000,"Remote":true`),
		ev(7, time.Second, `"RegistrySetValue","PID":1000,"TID":1,"Image":"\\??\\C:\\Users\\Alice\\loader.exe","Key":"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon","ValueName":"DefaultPassword","Type":"REG_SZ","DataSize":16,"Data":"Hunter2","DataHex":"480075006e00740065007200320000"`),
		fmt.Sprintf(`{"Event":"Detection","Time":"%s","Rule":"early_bird_apc","Severity":"high","Response":"alerted"}`, logTime(base.Add(1200*time.Millisecond))),
		ev(8, time.Hour, `"ProcessTerminated","PID":1000`), // after the window
		`not json`,
	)
	writeLines(t, filepath.Join(logs, "detection.log"),
		fmt.Sprintf(`{"Time":"%s","Rule":"early_bird_apc","Severity":"high","Action":"alert","Key":"2000","TargetPID":2000,"Image":"","EventSequences":[%d,%d],"Reported":true,"Events":[]}`,
			logTime(base.Add(1100*time.Millisecond)), 1764424800000003, 1764424800000006),
	)
	return logs, base
}

func testOptions(t *testing.T, logs string) options {
	install := t.TempDir()
	cfg := filepath.Join(install, "panoptes.config")
	os.WriteFile(cfg, []byte(`{"Exclusions":["C:\\Users\\Alice\\source\\"],"EnforceDetectionActions":false}`), 0o644)
	return options{
		LogsDir: logs, InstallDir: install, RulesDir: shippedRules, ConfigPath: cfg,
		Out: filepath.Join(t.TempDir(), "b.zip"), Context: 24 * time.Hour,
		Reorder: 2 * time.Second, Tolerance: 2 * time.Second,
		Note: "early bird test", Expect: []string{"early_bird_apc"},
	}
}

func TestPackageTimeWindow(t *testing.T) {
	logs, base := fixture(t)
	o := testOptions(t, logs)
	w := window{Mode: "time", Start: base, End: base.Add(5 * time.Second)}
	if _, err := build(o, w); err != nil {
		t.Fatal(err)
	}
	b, err := readBundle(o.Out)
	if err != nil {
		t.Fatal(err)
	}

	events := strings.Split(strings.TrimSpace(string(b.Files[eventsPath])), "\n")
	// context: PID 2000's ProcessCreated (named by the APC). Not PID 100 (exited) or 3000 (unnamed).
	// window: seq 5, 6, 7 and the Detection line
	if len(events) != 5 {
		t.Fatalf("got %d event lines:\n%s", len(events), b.Files[eventsPath])
	}
	if !strings.Contains(events[0], `"PID":2000`) || !strings.HasPrefix(events[0], `{"Event":"ProcessCreated"`) {
		t.Errorf("first line should be the victim's ProcessCreated: %s", events[0])
	}

	all := string(b.Files[eventsPath]) + string(b.Files[configPath]) + string(b.Files[manifestPath])
	for _, leak := range []string{"Hunter2", "Alice", "480075006e00"} {
		if strings.Contains(all, leak) {
			t.Errorf("bundle contains %q", leak)
		}
	}
	if !strings.Contains(all, `C:\\Users\\user1\\loader.exe`) {
		t.Errorf("user name not pseudonymized consistently")
	}

	m := b.Manifest
	if got := get(m, "event_counts", "total"); got != 4.0 {
		t.Errorf("total = %v", got)
	}
	if got := get(m, "event_counts", "by_source", "hook"); got != 1.0 {
		t.Errorf("hook events = %v", got)
	}
	if got := get(m, "event_counts", "by_source", "service"); got != 1.0 {
		t.Errorf("service events = %v", got)
	}
	if got := get(m, "capture", "context_events"); got != 1.0 {
		t.Errorf("context = %v", got)
	}
	if got := get(m, "schema", "events", "ApcQueued", "source"); got != "hook" {
		t.Errorf("ApcQueued source = %v", got)
	}
	if got := get(m, "detections", "recorded"); got != 1.0 {
		t.Errorf("recorded detections = %v", got)
	}
	if got := get(m, "detections", "replay", "by_rule", "early_bird_apc"); got != 1.0 {
		t.Errorf("replay early_bird_apc = %v (replay: %s)", got, b.Files[replayPath])
	}
	if get(m, "os", "build") == nil || get(m, "panoptes", "version") == nil {
		t.Errorf("manifest lacks os/panoptes info")
	}
	if get(m, "rules", "count").(float64) < 10 {
		t.Errorf("rules not bundled")
	}

	// Replaying with the bundled rules reproduces the baseline and finds the expected rule
	dir, err := b.extractRules()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ms, err := replayBytes(b.Files[eventsPath], dir, o.Reorder, o.Tolerance)
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	if ruleDiff(&sb, b, ms) {
		t.Errorf("expected rule reported missing:\n%s", sb.String())
	}
}

func TestRecordWindowByPosition(t *testing.T) {
	logs, base := fixture(t)
	o := testOptions(t, logs)
	// Recording started at the start of pano1.log and stopped before its last two lines
	from := logPosition{Number: 1}
	data, _ := os.ReadFile(filepath.Join(logs, "pano1.log"))
	lines := strings.SplitAfter(string(data), "\n")
	to := logPosition{Number: 1, Offset: int64(len(lines[0]) + len(lines[1]) + len(lines[2]) + len(lines[3]))}
	det, _ := endOfLog(logs, "detection", ".log")
	w := window{Mode: "record", Start: base, End: base.Add(2 * time.Second), From: from, To: to,
		DetFrom: logPosition{}, DetTo: det}
	if _, err := build(o, w); err != nil {
		t.Fatal(err)
	}
	b, err := readBundle(o.Out)
	if err != nil {
		t.Fatal(err)
	}
	if got := get(b.Manifest, "event_counts", "total"); got != 4.0 {
		t.Errorf("total = %v\n%s", got, b.Files[eventsPath])
	}
	if strings.Contains(string(b.Files[eventsPath]), `"ProcessTerminated","PID":1000`) {
		t.Errorf("line written after the recording stopped was included")
	}
}

func TestReadBundleRejectsTampering(t *testing.T) {
	logs, base := fixture(t)
	o := testOptions(t, logs)
	o.NoReplay = true
	if _, err := build(o, window{Mode: "time", Start: base, End: base.Add(5 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	src, _ := zip.OpenReader(o.Out)
	defer src.Close()
	bad := filepath.Join(t.TempDir(), "bad.zip")
	f, _ := os.Create(bad)
	zw := zip.NewWriter(f)
	for _, zf := range src.File {
		w, _ := zw.Create(zf.Name)
		rc, _ := zf.Open()
		var buf strings.Builder
		data := make([]byte, 1<<16)
		for {
			n, err := rc.Read(data)
			buf.Write(data[:n])
			if err != nil {
				break
			}
		}
		rc.Close()
		s := buf.String()
		if zf.Name == eventsPath {
			s += `{"Event":"Injected"}` + "\n"
		}
		w.Write([]byte(s))
	}
	zw.Close()
	f.Close()
	if _, err := readBundle(bad); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("tampered bundle accepted: %v", err)
	}
}

func TestManifestIsValidJSON(t *testing.T) {
	logs, base := fixture(t)
	o := testOptions(t, logs)
	o.NoReplay = true
	if _, err := build(o, window{Mode: "time", Start: base, End: base.Add(5 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	b, err := readBundle(o.Out)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(b.Files[manifestPath], &v); err != nil {
		t.Fatal(err)
	}
	if v["format_version"] != 1.0 {
		t.Errorf("format_version = %v", v["format_version"])
	}
}
