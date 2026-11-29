// PanoptesBundle records Panoptes telemetry, packages it with what is needed to understand it
// and shares it as one zip, so a kernel developer can tune the driver, the hooks and the
// detector's rules against a real capture.
//
//	PanoptesBundle record  [flags] [-- command args...]   capture while it runs, then package
//	PanoptesBundle package [flags] -last 30m              package what is already in the logs
//	PanoptesBundle replay  [-rules dir] bundle.zip        run rules over a bundle, compare to its baseline
//	PanoptesBundle inspect bundle.zip                     verify a bundle and summarize its manifest
//
// See README.md next to this file.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"time"
)

// panoptesVersion is the Panoptes release this tool was built with. The CMake build sets it
// from the project version (-ldflags -X main.panoptesVersion=...).
var panoptesVersion = "dev"

const toolVersion = "1.0.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "record":
		err = cmdRecord(os.Args[2:])
	case "package":
		err = cmdPackage(os.Args[2:])
	case "replay":
		err = cmdReplay(os.Args[2:])
	case "inspect":
		err = cmdInspect(os.Args[2:])
	case "-h", "-help", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		var exit exitError
		if errors.As(err, &exit) {
			os.Exit(int(exit))
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit %d", int(e)) }

func usage() {
	fmt.Fprint(os.Stderr, `PanoptesBundle: record, package and share Panoptes telemetry for rule and detection tuning

  record  [flags] [-- command args...]  capture while recording, then write the bundle
                                        (until -duration, Ctrl+C, or the command exits)
  package [flags] (-last d | -from t [-to t])
                                        bundle events already in the logs
  replay  [-rules dir] bundle.zip       replay a bundle with the bundled or your rules
  inspect bundle.zip                    verify checksums and summarize the manifest

Run "PanoptesBundle <command> -h" for the flags of a command.
`)
}

// ---- shared flags ----

func programData() string {
	if p := os.Getenv("ProgramData"); p != "" {
		return p
	}
	return `C:\ProgramData`
}

// defaultInstallDir is the folder PanoptesService.exe is in: this exe's folder or its parent
// (the installer puts this tool in tools\), else the default install location.
func defaultInstallDir() string {
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, d := range []string{dir, filepath.Dir(dir)} {
			if _, err := os.Stat(filepath.Join(d, "PanoptesService.exe")); err == nil {
				return d
			}
		}
	}
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "Panoptes")
}

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error {
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

func commonFlags(fs *flag.FlagSet) (*options, func() error) {
	o := &options{}
	var expect listFlag
	fs.StringVar(&o.LogsDir, "logs", filepath.Join(programData(), "Panoptes", "Logs"), "folder of pano*.log and detection*.log")
	fs.StringVar(&o.InstallDir, "install", defaultInstallDir(), "Panoptes install folder (PanoptesService.exe, rules\\, driver\\)")
	fs.StringVar(&o.RulesDir, "rules", "", "rules to bundle and replay (default <install>\\rules)")
	fs.StringVar(&o.ConfigPath, "config", "", "configuration to bundle (default <install>\\panoptes.config, the one the service reads)")
	fs.StringVar(&o.Out, "out", "", "bundle to write (default .\\panoptes-telemetry-<start UTC>.zip)")
	fs.StringVar(&o.Note, "note", "", "free text saved in the manifest: what was run, what should have been detected")
	fs.Var(&expect, "expect", "comma-separated rules that should fire in this capture (checked by replay)")
	fs.DurationVar(&o.Context, "context", 24*time.Hour, "look this far before the window for the ProcessCreated of its processes")
	fs.BoolVar(&o.KeepNames, "keep-names", false, "keep user and computer names (secrets are always redacted)")
	fs.BoolVar(&o.NoReplay, "no-replay", false, "do not replay the rules over the capture to record a baseline")
	fs.StringVar(&o.Commit, "commit", "", "Panoptes commit to record (default: the commit this tool was built from)")
	fs.DurationVar(&o.Reorder, "reorder", 2*time.Second, "replay: same as PanoptesDetector -reorder")
	fs.DurationVar(&o.Tolerance, "tolerance", 2*time.Second, "replay: same as PanoptesDetector -tolerance")
	finish := func() error {
		o.Expect = expect
		if o.RulesDir == "" {
			o.RulesDir = filepath.Join(o.InstallDir, "rules")
		}
		if o.ConfigPath == "" {
			o.ConfigPath = filepath.Join(o.InstallDir, "panoptes.config")
		}
		if _, err := os.Stat(o.LogsDir); err != nil {
			return fmt.Errorf("log folder %s: %w (run elevated, or pass -logs)", o.LogsDir, err)
		}
		return nil
	}
	return o, finish
}

func defaultOut(start time.Time) string {
	return fmt.Sprintf("panoptes-telemetry-%s.zip", start.UTC().Format("20060102T150405Z"))
}

func report(o *options, m map[string]any) {
	fmt.Fprintf(os.Stderr, "wrote %s\n", o.Out)
	fmt.Fprintf(os.Stderr, "  events: %v in the window, %v context\n",
		get(m, "event_counts", "total"), get(m, "capture", "context_events"))
	fmt.Fprintf(os.Stderr, "  detections: %v live, replay %v\n",
		get(m, "detections", "recorded"), get(m, "detections", "replay", "count"))
	fmt.Fprintf(os.Stderr, "  redactions: %v\n", get(m, "redaction", "total_hits"))
}

// ---- record ----

func cmdRecord(args []string) error {
	fs := flag.NewFlagSet("record", flag.ExitOnError)
	o, finish := commonFlags(fs)
	duration := fs.Duration("duration", 0, "stop after this long (default: until Ctrl+C, or until the command exits)")
	grace := fs.Duration("grace", 3*time.Second, "keep reading this long after stopping: hook events arrive about a second late")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: PanoptesBundle record [flags] [-- command args...]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if err := finish(); err != nil {
		return err
	}
	command := fs.Args()

	w := window{Mode: "record", Command: command, Grace: *grace}
	var err error
	if w.From, err = endOfLog(o.LogsDir, "pano", ".log"); err != nil {
		return err
	}
	if w.DetFrom, err = endOfLog(o.LogsDir, "detection", ".log"); err != nil {
		return err
	}
	w.Start = time.Now().UTC()
	if o.Out == "" {
		o.Out = defaultOut(w.Start)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}

	switch {
	case len(command) > 0:
		fmt.Fprintf(os.Stderr, "recording while %s runs...\n", filepath.Base(command[0]))
		// Not CommandContext: Ctrl+C reaches the child through the console anyway, and
		// -duration ends the recording, not the program under test
		cmd := exec.Command(command[0], command[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("starting %s: %w", command[0], err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			code := 0
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else if err != nil {
				code = -1
			}
			w.ExitCode = &code
		case <-ctx.Done():
			fmt.Fprintln(os.Stderr, "recording stopped; the command keeps running")
		}
	case *duration > 0:
		fmt.Fprintf(os.Stderr, "recording for %s (Ctrl+C to stop early)...\n", *duration)
		<-ctx.Done()
	default:
		fmt.Fprintln(os.Stderr, "recording; press Ctrl+C to stop...")
		<-ctx.Done()
	}
	stop()

	w.End = time.Now().UTC()
	if *grace > 0 {
		fmt.Fprintf(os.Stderr, "waiting %s for late events...\n", *grace)
		time.Sleep(*grace)
	}
	if w.To, err = endOfLog(o.LogsDir, "pano", ".log"); err != nil {
		return err
	}
	if w.DetTo, err = endOfLog(o.LogsDir, "detection", ".log"); err != nil {
		return err
	}
	m, err := build(*o, w)
	if err != nil {
		return err
	}
	report(o, m)
	return nil
}

// ---- package ----

// parseTime accepts RFC 3339 and the log's own format (taken as UTC, as the log writes it).
func parseTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, logTimeLayout, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot parse time %q (use RFC 3339, e.g. 2026-11-29T14:00:00Z, or \"2026/11/29 14:00:00\" UTC)", s)
}

func cmdPackage(args []string) error {
	fs := flag.NewFlagSet("package", flag.ExitOnError)
	o, finish := commonFlags(fs)
	last := fs.Duration("last", 0, "the window is the last d (e.g. 30m)")
	from := fs.String("from", "", "window start (RFC 3339, or the log's \"yyyy/MM/dd HH:mm:ss\" in UTC)")
	to := fs.String("to", "", "window end (default now)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: PanoptesBundle package [flags] (-last d | -from t [-to t])")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if err := finish(); err != nil {
		return err
	}
	w := window{Mode: "time", End: time.Now().UTC()}
	switch {
	case *last > 0 && *from == "":
		w.Start = w.End.Add(-*last)
	case *from != "" && *last == 0:
		var err error
		if w.Start, err = parseTime(*from); err != nil {
			return err
		}
		if *to != "" {
			if w.End, err = parseTime(*to); err != nil {
				return err
			}
		}
	default:
		fs.Usage()
		return exitError(2)
	}
	if !w.End.After(w.Start) {
		return fmt.Errorf("the window ends before it starts")
	}
	if o.Out == "" {
		o.Out = defaultOut(w.Start)
	}
	m, err := build(*o, w)
	if err != nil {
		return err
	}
	report(o, m)
	return nil
}

// ---- replay ----

func cmdReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ExitOnError)
	rulesDir := fs.String("rules", "", "rules to replay (default: the rules in the bundle)")
	out := fs.String("out", "", "write the matches here instead of stdout (NDJSON)")
	reorderDelay := fs.Duration("reorder", 2*time.Second, "same as PanoptesDetector -reorder")
	tolerance := fs.Duration("tolerance", 2*time.Second, "same as PanoptesDetector -tolerance")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: PanoptesBundle replay [-rules dir] [-out file] bundle.zip")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() != 1 {
		fs.Usage()
		return exitError(2)
	}
	b, err := readBundle(fs.Arg(0))
	if err != nil {
		return err
	}
	dir := *rulesDir
	if dir == "" {
		if dir, err = b.extractRules(); err != nil {
			return err
		}
		defer os.RemoveAll(dir)
	}
	ms, err := replayBytes(b.Files[eventsPath], dir, *reorderDelay, *tolerance)
	if err != nil {
		return err
	}
	data := matchesNDJSON(ms)
	if *out != "" {
		if err := os.WriteFile(*out, data, 0o644); err != nil {
			return err
		}
	} else {
		os.Stdout.Write(data)
	}
	which := "bundled rules"
	if *rulesDir != "" {
		which = *rulesDir
	}
	fmt.Fprintf(os.Stderr, "\n%d matches with %s. live = PanoptesDetector during the capture, baseline = bundled rules at packaging\n", len(ms), which)
	if ruleDiff(os.Stderr, b, ms) {
		return exitError(3)
	}
	return nil
}

// ---- inspect ----

func cmdInspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print the whole manifest")
	fs.Parse(args)
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: PanoptesBundle inspect [-json] bundle.zip")
		return exitError(2)
	}
	b, err := readBundle(fs.Arg(0))
	if err != nil {
		return err
	}
	if *asJSON {
		os.Stdout.Write(b.Files[manifestPath])
		return nil
	}
	m := b.Manifest
	fmt.Printf("checksums OK (%d files)\n", len(b.Files))
	fmt.Printf("Panoptes   %v commit %v\n", get(m, "panoptes", "version"), get(m, "panoptes", "commit"))
	fmt.Printf("OS         %v %v (%v)\n", get(m, "os", "ProductName"), get(m, "os", "DisplayVersion"), get(m, "os", "full_build"))
	fmt.Printf("capture    %v, %v to %v (%v)\n", get(m, "capture", "mode"), get(m, "capture", "start_utc"),
		get(m, "capture", "end_utc"), get(m, "capture", "duration"))
	if n := get(m, "capture", "note"); n != nil {
		fmt.Printf("note       %v\n", n)
	}
	fmt.Printf("events     %v (+%v context)\n", get(m, "event_counts", "total"), get(m, "capture", "context_events"))
	if by, ok := get(m, "event_counts", "by_event").(map[string]any); ok {
		keys := make([]string, 0, len(by))
		for k := range by {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return by[keys[i]].(float64) > by[keys[j]].(float64) })
		for _, k := range keys {
			fmt.Printf("  %-34s %v\n", k, by[k])
		}
	}
	fmt.Printf("detections %v live, %v on replay\n", get(m, "detections", "recorded"), get(m, "detections", "replay", "count"))
	fmt.Printf("redactions %v\n", get(m, "redaction", "total_hits"))
	return nil
}

// ---- build info ----

func buildCommit() (commit string, modified bool, source string) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "", false, ""
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			commit = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if commit != "" {
		source = "PanoptesBundle build (go buildvcs), built from the same tree as the rest of Panoptes"
	}
	return commit, modified, source
}

func toolInfo() map[string]any {
	info := map[string]any{"name": "PanoptesBundle", "version": toolVersion, "go": runtime.Version()}
	if c, m, _ := buildCommit(); c != "" {
		info["commit"], info["tree_modified"] = c, m
	}
	return info
}
