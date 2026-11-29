package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Ap3x/Panoptes/detector/src/rules"
)

// The bundle's layout. formatVersion changes when a consumer would have to read it differently.
const (
	bundleFormat  = "panoptes-telemetry-bundle"
	formatVersion = 1

	eventsPath     = "events/pano.ndjson"
	detectionsPath = "detections/detection.ndjson"
	replayPath     = "detections/replay.ndjson"
	configPath     = "config/panoptes.config"
	rulesPrefix    = "rules/"
	manifestPath   = "manifest.json"
	sumsPath       = "SHA256SUMS"
	readmePath     = "README.txt"
)

// options are the settings shared by record and package.
type options struct {
	LogsDir    string
	InstallDir string
	RulesDir   string
	ConfigPath string
	Out        string
	Note       string
	Expect     []string
	Context    time.Duration // how far before the window to look for the ProcessCreated of its processes
	KeepNames  bool
	NoReplay   bool
	Commit     string
	Reorder    time.Duration
	Tolerance  time.Duration
}

// window is the part of the log a bundle holds. A recording is bounded by log positions
// (exactly the lines written while it ran); a package by event time.
type window struct {
	Mode       string // "record" or "time"
	Start, End time.Time
	// record mode: [From, To) in pano*.log and [DetFrom, DetTo) in detection*.log
	From, To       logPosition
	DetFrom, DetTo logPosition
	Command        []string
	ExitCode       *int
	Grace          time.Duration
}

func (w window) contains(line logLine, from, to logPosition) bool {
	if w.Mode == "record" {
		return !line.Pos.before(from) && line.Pos.before(to)
	}
	return !line.Time.IsZero() && !line.Time.Before(w.Start) && !line.Time.After(w.End)
}

// collected is what was read from the logs, already redacted.
type collected struct {
	Context    []logLine // ProcessCreated lines from before the window, for its processes
	Events     []logLine // the window's pano.log lines
	Detections []logLine // the window's detection.log records
}

// pidFields name the processes an event involves; the window's processes are those it names.
var pidFields = []string{"PID", "ParentPID", "TargetProcessId", "CreatorPID"}

func collect(o options, w window, red *redactor) (*collected, error) {
	c := &collected{}
	notBefore := w.Start.Add(-o.Context)
	created := map[uint64]logLine{} // live processes before the window, by PID

	err := readLog(o.LogsDir, "pano", ".log", notBefore, func(line logLine) error {
		if w.contains(line, w.From, w.To) {
			c.Events = append(c.Events, line)
			return nil
		}
		// Lines after a time window, or written after a recording stopped, are not part of it
		if w.Mode == "record" && !line.Pos.before(w.From) {
			return nil
		}
		if w.Mode == "time" && (line.Time.IsZero() || line.Time.After(w.End)) {
			return nil
		}
		if line.Time.Before(notBefore) {
			return nil
		}
		pid, ok := fieldUint(line.Fields, "PID")
		if !ok {
			return nil
		}
		switch eventName(line.Fields) {
		case "ProcessCreated":
			created[pid] = line
		case "ProcessTerminated":
			delete(created, pid)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading pano.log: %w", err)
	}

	// The ProcessCreated of each process the window names, so `sequence by PID` rules whose
	// first step is the process start can still match, and Image/CommandLine are known
	seen := map[uint64]bool{}
	for _, line := range c.Events {
		for _, f := range pidFields {
			if pid, ok := fieldUint(line.Fields, f); ok && pid != 0 && !seen[pid] {
				seen[pid] = true
				if pc, ok := created[pid]; ok {
					c.Context = append(c.Context, pc)
				}
			}
		}
	}
	sort.Slice(c.Context, func(i, j int) bool { return c.Context[i].Pos.before(c.Context[j].Pos) })

	err = readLog(o.LogsDir, "detection", ".log", w.Start, func(line logLine) error {
		if w.contains(line, w.DetFrom, w.DetTo) {
			c.Detections = append(c.Detections, line)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading detection.log: %w", err)
	}

	for _, lines := range [][]logLine{c.Context, c.Events, c.Detections} {
		for i := range lines {
			raw, err := red.Line(lines[i].Raw, lines[i].Fields)
			if err != nil {
				return nil, fmt.Errorf("redacting a line: %w", err)
			}
			if !bytes.Equal(raw, lines[i].Raw) {
				re, ok := parseLogLine(raw)
				if !ok {
					return nil, fmt.Errorf("redaction produced invalid JSON")
				}
				re.Pos = lines[i].Pos
				lines[i] = re
			}
		}
	}
	return c, nil
}

func ndjson(lines ...[]logLine) []byte {
	var b bytes.Buffer
	for _, ls := range lines {
		for _, l := range ls {
			b.Write(l.Raw)
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// bundleFile is one file of the zip.
type bundleFile struct {
	Path string
	Data []byte
}

// build reads the window, redacts it and writes the zip. It returns the manifest.
func build(o options, w window) (map[string]any, error) {
	host, domain := computerAndDomain()
	red := newRedactor(!o.KeepNames, host, domain)
	c, err := collect(o, w, red)
	if err != nil {
		return nil, err
	}
	if len(c.Events) == 0 {
		fmt.Fprintln(os.Stderr, "warning: no events in the window. Is PanoptesService running, and is -logs its log folder?")
	}

	var files []bundleFile
	files = append(files, bundleFile{eventsPath, ndjson(c.Context, c.Events)})
	files = append(files, bundleFile{detectionsPath, ndjson(c.Detections)})

	ruleFiles, ruleInfo, err := readRules(o.RulesDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: rules not bundled: %v\n", err)
		ruleInfo = map[string]any{"error": err.Error()}
	}
	files = append(files, ruleFiles...)

	configInfo := map[string]any{"source": o.ConfigPath}
	if data, err := os.ReadFile(o.ConfigPath); err != nil {
		configInfo["error"] = "not found"
	} else {
		doc, err := red.JSONDocument(data)
		if err != nil {
			// Still worth having for its exclusions; redact it as text
			doc = []byte(red.String(string(data)))
			configInfo["note"] = "not valid JSON (" + err.Error() + "); redacted as text"
		}
		files = append(files, bundleFile{configPath, doc})
		configInfo["path"] = configPath
	}

	replayInfo := map[string]any{"ran": false}
	if !o.NoReplay && len(ruleFiles) > 0 {
		matches, err := replayBytes(files[0].Data, o.RulesDir, o.Reorder, o.Tolerance)
		if err != nil {
			replayInfo["error"] = err.Error()
		} else {
			files = append(files, bundleFile{replayPath, matchesNDJSON(matches)})
			replayInfo = map[string]any{"ran": true, "path": replayPath, "count": len(matches),
				"by_rule": countMatches(matches), "reorder": o.Reorder.String(), "tolerance": o.Tolerance.String()}
		}
	}

	files = append(files, bundleFile{readmePath, []byte(bundleReadme)})

	m := manifest(o, w, c, red, ruleInfo, configInfo, replayInfo, files)
	mj, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	// The manifest's own paths (install folder, rules and config sources) get the same
	// pseudonymization as the events
	if mj, err = red.JSONDocument(mj); err != nil {
		return nil, err
	}
	files = append([]bundleFile{{manifestPath, mj}}, files...)
	files = append(files, bundleFile{sumsPath, sha256Sums(files)})

	if err := writeZip(o.Out, files); err != nil {
		return nil, err
	}
	return m, nil
}

func readRules(dir string) ([]bundleFile, map[string]any, error) {
	if dir == "" {
		return nil, nil, fmt.Errorf("no rules folder")
	}
	// Compiling them all is the check the detector does at startup
	compiled, err := rules.LoadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	var files []bundleFile
	var list []map[string]any
	for _, pattern := range []string{"*.yaml", "*.yml"} {
		paths, _ := filepath.Glob(filepath.Join(dir, pattern))
		for _, p := range paths {
			data, err := os.ReadFile(p)
			if err != nil {
				return nil, nil, err
			}
			var defs []rules.File
			yaml.Unmarshal(data, &defs)
			names := make([]string, 0, len(defs))
			for _, d := range defs {
				names = append(names, d.Name)
			}
			sum := sha256.Sum256(data)
			list = append(list, map[string]any{"file": rulesPrefix + filepath.Base(p),
				"sha256": hex.EncodeToString(sum[:]), "rules": len(names), "names": names})
			files = append(files, bundleFile{rulesPrefix + filepath.Base(p), data})
		}
	}
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("no *.yaml rules in %s", dir)
	}
	return files, map[string]any{"source": dir, "count": len(compiled), "files": list}, nil
}

func sha256Sums(files []bundleFile) []byte {
	var b strings.Builder
	for _, f := range files {
		sum := sha256.Sum256(f.Data)
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(sum[:]), f.Path)
	}
	return []byte(b.String())
}

func writeZip(path string, files []bundleFile) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".partial"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)
	now := time.Now()
	for _, bf := range files {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: bf.Path, Method: zip.Deflate, Modified: now})
		if err != nil {
			f.Close()
			return err
		}
		if _, err := w.Write(bf.Data); err != nil {
			f.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---- manifest ----

// Where each kind of event comes from, so the bundle says which component to look at for a
// missing or wrong event
var providers = []map[string]any{
	{
		"source":    "driver",
		"component": "Panoptes.sys (kernel minifilter, altitude 385100)",
		"transport": `\\.\Panoptes, IOCTL_PANOPTES_GET_EVENT inverted call (src/driver/include/pano_events.h)`,
		"callbacks": "process create/exit, image load, registry (CmRegisterCallbackEx), file system minifilter",
	},
	{
		"source":    "hook",
		"component": "PanoptesDLLx64.dll / PanoptesDLLx86.dll (ntdll hooks injected by kernel APC)",
		"transport": "ETW TraceLogging provider Panoptes.Hook {d9aa2fdd-2853-4a97-a42f-e77e42921704}, real-time session \"Panoptes Hook Trace\"",
		"note":      "arrives about 1s late; timestamped by a different clock than driver events",
	},
	{
		"source":    "service",
		"component": "PanoptesService.exe (Detection, scan results; no Seq)",
		"transport": "written directly to pano.log",
	},
	{
		"source":    "detector",
		"component": "PanoptesDetector.exe (detection.log records)",
		"transport": "detection*.log",
	},
}

type eventSchema struct {
	Source string              `json:"source"`
	Count  int                 `json:"count"`
	Fields map[string][]string `json:"fields"` // field -> JSON types seen
}

func jsonType(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case json.Number, float64:
		return "number"
	case bool:
		return "bool"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	case nil:
		return "null"
	}
	return "unknown"
}

func schemaOf(lines []logLine) (map[string]*eventSchema, map[string]int, map[string]int) {
	schema := map[string]*eventSchema{}
	byEvent := map[string]int{}
	bySource := map[string]int{}
	for _, l := range lines {
		name := eventName(l.Fields)
		if name == "" {
			name = "(no Event)"
		}
		src := eventSource(l)
		byEvent[name]++
		bySource[src]++
		s := schema[name]
		if s == nil {
			s = &eventSchema{Source: src, Fields: map[string][]string{}}
			schema[name] = s
		} else if s.Source != src && !strings.Contains(s.Source, src) {
			s.Source += "," + src // EventsDropped comes from both the driver and the hook
		}
		s.Count++
		for k, v := range l.Fields {
			t := jsonType(v)
			if !contains(s.Fields[k], t) {
				s.Fields[k] = append(s.Fields[k], t)
				sort.Strings(s.Fields[k])
			}
		}
	}
	return schema, byEvent, bySource
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func captureInfo(w window, c *collected, o options) map[string]any {
	info := map[string]any{
		"mode":           w.Mode,
		"start_utc":      w.Start.UTC().Format(time.RFC3339Nano),
		"end_utc":        w.End.UTC().Format(time.RFC3339Nano),
		"duration":       w.End.Sub(w.Start).Round(time.Millisecond).String(),
		"context_window": o.Context.String(),
		"context_events": len(c.Context),
		"window_events":  len(c.Events),
	}
	if w.Mode == "record" {
		info["flush_grace"] = w.Grace.String()
		info["log_start"] = fmt.Sprintf("pano%s.log @ %d", numberSuffix(w.From.Number), w.From.Offset)
		info["log_end"] = fmt.Sprintf("pano%s.log @ %d", numberSuffix(w.To.Number), w.To.Offset)
		if len(w.Command) > 0 {
			// Only the program, not its arguments: they may hold secrets the redactor
			// cannot recognize. The events have the redacted command line
			info["command"] = filepath.Base(w.Command[0])
			if w.ExitCode != nil {
				info["command_exit_code"] = *w.ExitCode
			}
		}
	}
	var first, last uint64
	var tmin, tmax time.Time
	for _, l := range c.Events {
		if l.HasSeq {
			if first == 0 || l.Seq < first {
				first = l.Seq
			}
			if l.Seq > last {
				last = l.Seq
			}
		}
		if !l.Time.IsZero() {
			if tmin.IsZero() || l.Time.Before(tmin) {
				tmin = l.Time
			}
			if l.Time.After(tmax) {
				tmax = l.Time
			}
		}
	}
	if first != 0 {
		info["first_seq"], info["last_seq"] = first, last
	}
	if !tmin.IsZero() {
		info["first_event_utc"] = tmin.Format(time.RFC3339Nano)
		info["last_event_utc"] = tmax.Format(time.RFC3339Nano)
	}
	return info
}

func numberSuffix(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprint(n)
}

func manifest(o options, w window, c *collected, red *redactor, ruleInfo, configInfo, replayInfo map[string]any,
	files []bundleFile) map[string]any {
	schema, byEvent, bySource := schemaOf(c.Events)
	_, ctxByEvent, _ := schemaOf(c.Context)

	recorded := map[string]int{}
	for _, d := range c.Detections {
		if r, ok := d.Fields["Rule"].(string); ok {
			recorded[r]++
		}
	}

	var fileList []map[string]any
	for _, f := range files {
		sum := sha256.Sum256(f.Data)
		fileList = append(fileList, map[string]any{"path": f.Path, "bytes": len(f.Data), "sha256": hex.EncodeToString(sum[:])})
	}

	m := map[string]any{
		"format":         bundleFormat,
		"format_version": formatVersion,
		"created_utc":    time.Now().UTC().Format(time.RFC3339),
		"tool":           toolInfo(),
		"panoptes":       panoptesInfo(o),
		"os":             osInfo(),
		"capture":        withNotes(captureInfo(w, c, o), o),
		"providers":      providers,
		"event_counts": map[string]any{
			"total":            len(c.Events),
			"by_event":         byEvent,
			"by_source":        bySource,
			"context_by_event": ctxByEvent,
		},
		"schema": map[string]any{
			"format":  "NDJSON, one event per line, Event first; Time is UTC \"yyyy/MM/dd HH:mm:ss.fff\"; Seq orders driver and hook events across pano*.log files",
			"docs":    "src/service/README.md#logs, src/detector/README.md#field-notes",
			"events":  schema,
			"derived": "field types are those seen in this capture, not every field an event can have",
		},
		"rules":  ruleInfo,
		"config": configInfo,
		"detections": map[string]any{
			"recorded":         len(c.Detections),
			"recorded_by_rule": recorded,
			"recorded_path":    detectionsPath,
			"replay":           replayInfo,
		},
		"redaction": red.Summary(),
		"files":     fileList,
	}
	return m
}

// withNotes adds the operator's notes to the capture section.
func withNotes(info map[string]any, o options) map[string]any {
	if o.Note != "" {
		info["note"] = o.Note
	}
	if len(o.Expect) > 0 {
		info["expected_rules"] = o.Expect
	}
	return info
}

func panoptesInfo(o options) map[string]any {
	info := map[string]any{"install_dir": o.InstallDir}
	commit, modified, source := buildCommit()
	if o.Commit != "" {
		commit, modified, source = o.Commit, false, "-commit flag"
	}
	info["version"] = panoptesVersion
	if commit != "" {
		info["commit"] = commit
		info["commit_source"] = source
		info["tree_modified"] = modified
	}
	var bins []map[string]any
	for _, rel := range []string{"PanoptesService.exe", "PanoptesDetector.exe", "PanoptesContainer.exe",
		"PanoptesDLLx64.dll", "PanoptesDLLx86.dll", `driver\Panoptes.sys`} {
		bins = append(bins, fileInfo(filepath.Join(o.InstallDir, rel)))
	}
	// The driver that is actually loaded is the copy Panoptes.inf installs
	loaded := fileInfo(filepath.Join(os.Getenv("SystemRoot"), `System32\drivers\Panoptes\Panoptes.sys`))
	loaded["name"] = `System32\drivers\Panoptes\Panoptes.sys`
	bins = append(bins, loaded)
	info["binaries"] = bins
	info["driver_service"] = driverService()
	for _, b := range bins {
		if b["name"] == "PanoptesService.exe" {
			if v, ok := b["file_version"]; ok {
				info["installed_version"] = v
			}
		}
	}
	return info
}

const bundleReadme = `Panoptes telemetry bundle
=========================

manifest.json                 what this is: Panoptes version/commit, OS build, capture window,
                              event schema and providers, event counts, rules, redaction summary
events/pano.ndjson            the captured pano.log lines, in log order. Lines before
                              capture.first_seq are context: the ProcessCreated of processes the
                              window involves that started before it
detections/detection.ndjson   what PanoptesDetector matched live during the window
detections/replay.ndjson      what the bundled rules match when the events are replayed (baseline)
rules/                        the rules that were installed when the bundle was made
config/panoptes.config        the service configuration (exclusions decide what was logged)
SHA256SUMS                    checksums of every other file

Replay against your own rules (from src/detector in the Panoptes tree):

    go run ./tools/bundle replay -rules rules <bundle.zip>
    PanoptesBundle.exe replay -rules C:\path\to\rules <bundle.zip>

or extract the zip and use the detector directly:

    PanoptesDetector.exe -rules rules -replay events\pano.ndjson

Secrets in command lines, registry data and URLs were replaced with [REDACTED]; user and
computer names were pseudonymized (user1, HOST) unless manifest.redaction.pseudonymized is false.
`
