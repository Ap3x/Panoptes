package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The Time format the service writes (FormatSystemTime in src/service/src/utils.cpp), in UTC.
// Go's parser accepts the fractional second without it being in the layout, which also reads
// the whole-second times of older logs.
const logTimeLayout = "2006/01/02 15:04:05"

// logFile is one file of a rotating log: base.ext is number 0, base<n>.ext is number n. The
// service and the detector both write the newest number and never go back to an older one.
type logFile struct {
	Path   string
	Number int
}

// rotatingLogFiles lists dir's base*.ext files of a rotating log in the order they were
// written (pano.log, pano1.log, pano2.log, ...). Other names that match the wildcard, such as
// pano.log.bak or panoX.log, are not part of it.
func rotatingLogFiles(dir, base, ext string) ([]logFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []logFile
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || len(name) < len(base)+len(ext) ||
			!strings.EqualFold(name[:len(base)], base) || !strings.EqualFold(name[len(name)-len(ext):], ext) {
			continue
		}
		digits := name[len(base) : len(name)-len(ext)]
		n := 0
		if digits != "" {
			if len(digits) > 9 || strings.Trim(digits, "0123456789") != "" {
				continue
			}
			n, _ = strconv.Atoi(digits)
		}
		files = append(files, logFile{Path: filepath.Join(dir, name), Number: n})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Number < files[j].Number })
	return files, nil
}

// logPosition is a point in a rotating log: an offset into one of its files.
type logPosition struct {
	Number int
	Offset int64
}

func (p logPosition) before(o logPosition) bool {
	return p.Number < o.Number || (p.Number == o.Number && p.Offset < o.Offset)
}

// endOfLog is where the next line of the log will be written: the end of its newest file.
// With no file yet, it is the start of file 0.
func endOfLog(dir, base, ext string) (logPosition, error) {
	files, err := rotatingLogFiles(dir, base, ext)
	if err != nil && !os.IsNotExist(err) {
		return logPosition{}, err
	}
	if len(files) == 0 {
		return logPosition{}, nil
	}
	last := files[len(files)-1]
	st, err := os.Stat(last.Path)
	if err != nil {
		return logPosition{}, err
	}
	return logPosition{Number: last.Number, Offset: st.Size()}, nil
}

// logLine is one line of a log, with what the bundle needs to know about it.
type logLine struct {
	Raw    []byte // the line as written, without its newline
	Pos    logPosition
	Fields map[string]any
	Time   time.Time // zero when the line has no parseable Time
	Seq    uint64    // 0 when the line has none (the service's own lines)
	HasSeq bool
}

// readLog calls fn for every complete JSON line of the rotating log, in the order written,
// skipping files last written before notBefore (they cannot hold anything at or after it).
// A line still being written (no newline yet) is left out. Lines that are not JSON objects
// are skipped, as the detector's replay does.
func readLog(dir, base, ext string, notBefore time.Time, fn func(logLine) error) error {
	files, err := rotatingLogFiles(dir, base, ext)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for i, lf := range files {
		// The newest file is always read; an older one is only finished with once a newer one
		// exists, so its modification time is when its last line was written
		if !notBefore.IsZero() && i < len(files)-1 {
			if st, err := os.Stat(lf.Path); err == nil && st.ModTime().Before(notBefore) {
				continue
			}
		}
		if err := readLogFile(lf, fn); err != nil {
			return fmt.Errorf("%s: %w", lf.Path, err)
		}
	}
	return nil
}

func readLogFile(lf logFile, fn func(logLine) error) error {
	// The service has the file open for writing; open it for reading with sharing, which
	// os.Open does (FILE_SHARE_READ|FILE_SHARE_WRITE)
	f, err := os.Open(lf.Path)
	if err != nil {
		return err
	}
	defer f.Close()

	r := bufio.NewReaderSize(f, 1<<20)
	var offset int64
	for {
		raw, err := r.ReadBytes('\n')
		start := offset
		offset += int64(len(raw))
		if err == io.EOF {
			return nil // a partial last line is still being written
		}
		if err != nil {
			return err
		}
		raw = bytes.TrimRight(raw, "\r\n")
		line, ok := parseLogLine(raw)
		if !ok {
			continue
		}
		line.Pos = logPosition{Number: lf.Number, Offset: start}
		if err := fn(line); err != nil {
			return err
		}
	}
}

func parseLogLine(raw []byte) (logLine, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var fields map[string]any
	if dec.Decode(&fields) != nil || fields == nil {
		return logLine{}, false
	}
	line := logLine{Raw: append([]byte(nil), raw...), Fields: fields}
	if ts, ok := fields["Time"].(string); ok {
		if t, err := time.Parse(logTimeLayout, ts); err == nil {
			line.Time = t
		}
	}
	if n, ok := fields["Seq"].(json.Number); ok {
		if s, err := strconv.ParseUint(n.String(), 10, 64); err == nil {
			line.Seq, line.HasSeq = s, true
		}
	}
	return line, true
}

// eventName is the line's Event, "" if it has none.
func eventName(fields map[string]any) string {
	s, _ := fields["Event"].(string)
	return s
}

// eventSource says which component produced a pano.log line: "hook" for the hook DLL's ETW
// events (they carry Source "Hook"), "driver" for the driver's events (every other line with a
// Seq), and "service" for the service's own lines (Detection, scan results), which have no Seq.
func eventSource(line logLine) string {
	if s, _ := line.Fields["Source"].(string); strings.EqualFold(s, "Hook") {
		return "hook"
	}
	if line.HasSeq {
		return "driver"
	}
	return "service"
}

// fieldUint reads a numeric field of a line.
func fieldUint(fields map[string]any, name string) (uint64, bool) {
	switch v := fields[name].(type) {
	case json.Number:
		n, err := strconv.ParseUint(v.String(), 10, 64)
		return n, err == nil
	case float64:
		return uint64(v), v >= 0
	}
	return 0, false
}
