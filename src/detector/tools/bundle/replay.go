package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Ap3x/Panoptes/detector/src/engine"
	"github.com/Ap3x/Panoptes/detector/src/rules"
	"github.com/Ap3x/Panoptes/detector/src/source"
)

// replayedMatch is one detection of a replay, in the shape PanoptesDetector -replay prints,
// without the matched events (they are in events/pano.ndjson, by Seq).
type replayedMatch struct {
	Rule           string         `json:"Rule"`
	Description    string         `json:"Description"`
	Severity       rules.Severity `json:"Severity"`
	Action         rules.Action   `json:"Action"`
	Key            string         `json:"Key"`
	TargetPID      uint32         `json:"TargetPID"`
	Image          string         `json:"Image"`
	EventSequences []uint64       `json:"EventSequences"`
}

// replayFile runs the rules in rulesDir over an NDJSON log the way PanoptesDetector -replay
// does: the same parsing (source.Replay), reordering and tolerance, sweeping on log time.
func replayFile(eventsFile, rulesDir string, reorderDelay, tolerance time.Duration) ([]replayedMatch, error) {
	rs, err := rules.LoadDir(rulesDir)
	if err != nil {
		return nil, fmt.Errorf("loading rules: %w", err)
	}
	eng := engine.New(rs)
	eng.Tolerance = tolerance
	reorder := engine.NewReorderer(reorderDelay)

	events := make(chan engine.Event, 4096)
	errc := make(chan error, 1)
	go func() { errc <- source.Replay(eventsFile, events) }()

	var out []replayedMatch
	process := func(evs []engine.Event) {
		for _, ev := range evs {
			for _, m := range eng.Process(ev) {
				pid, _ := m.TargetPID()
				out = append(out, replayedMatch{Rule: m.Rule.Name, Description: m.Rule.Description,
					Severity: m.Rule.Severity, Action: m.Rule.Action, Key: m.Key, TargetPID: pid,
					Image: m.TargetImage(), EventSequences: m.Sequences()})
			}
			eng.Sweep(ev.Time)
		}
	}
	for ev := range events {
		reorder.Push(ev)
		process(reorder.Pop(reorder.ReplayWatermark()))
	}
	process(reorder.Flush())
	if err := <-errc; err != nil {
		return nil, err
	}
	return out, nil
}

// replayBytes replays events held in memory (the bundle being built).
func replayBytes(events []byte, rulesDir string, reorderDelay, tolerance time.Duration) ([]replayedMatch, error) {
	f, err := os.CreateTemp("", "panoptes-bundle-*.ndjson")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(events); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return replayFile(f.Name(), rulesDir, reorderDelay, tolerance)
}

func matchesNDJSON(ms []replayedMatch) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	for _, m := range ms {
		enc.Encode(m)
	}
	return b.Bytes()
}

func countMatches(ms []replayedMatch) map[string]int {
	c := map[string]int{}
	for _, m := range ms {
		c[m.Rule]++
	}
	return c
}

// ---- reading a bundle ----

type openBundle struct {
	Files    map[string][]byte
	Manifest map[string]any
}

// readBundle opens a bundle zip and checks every file against SHA256SUMS. A file that is
// missing from SHA256SUMS, or a checksum that does not match, is an error.
func readBundle(zipPath string) (*openBundle, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	b := &openBundle{Files: map[string][]byte{}}
	for _, f := range zr.File {
		// Names come from the zip; only plain relative paths are accepted
		clean := path.Clean(f.Name)
		if f.FileInfo().IsDir() {
			continue
		}
		if clean != f.Name || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") || strings.Contains(clean, `\`) || strings.Contains(clean, ":") {
			return nil, fmt.Errorf("bundle has an unsafe file name %q", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		// Bundles are logs: cap each file well above anything the service rotates to
		data, err := io.ReadAll(io.LimitReader(rc, 1<<30))
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		b.Files[f.Name] = data
	}
	sums, ok := b.Files[sumsPath]
	if !ok {
		return nil, fmt.Errorf("not a Panoptes bundle: no %s", sumsPath)
	}
	listed := map[string]bool{sumsPath: true}
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		sum, name, ok := strings.Cut(strings.TrimSpace(line), "  ")
		if !ok {
			return nil, fmt.Errorf("%s: bad line %q", sumsPath, line)
		}
		data, ok := b.Files[name]
		if !ok {
			return nil, fmt.Errorf("%s lists %s, which is not in the bundle", sumsPath, name)
		}
		got := sha256.Sum256(data)
		if hex.EncodeToString(got[:]) != sum {
			return nil, fmt.Errorf("%s does not match its checksum", name)
		}
		listed[name] = true
	}
	for name := range b.Files {
		if !listed[name] {
			return nil, fmt.Errorf("%s is not in %s", name, sumsPath)
		}
	}
	if err := json.Unmarshal(b.Files[manifestPath], &b.Manifest); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if b.Manifest["format"] != bundleFormat {
		return nil, fmt.Errorf("not a Panoptes bundle (format %v)", b.Manifest["format"])
	}
	return b, nil
}

// extractRules writes the bundle's rules to a new temporary folder.
func (b *openBundle) extractRules() (string, error) {
	dir, err := os.MkdirTemp("", "panoptes-bundle-rules-*")
	if err != nil {
		return "", err
	}
	for name, data := range b.Files {
		if !strings.HasPrefix(name, rulesPrefix) || strings.Contains(name[len(rulesPrefix):], "/") {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, name[len(rulesPrefix):]), data, 0o644); err != nil {
			os.RemoveAll(dir)
			return "", err
		}
	}
	return dir, nil
}

func get(m map[string]any, keys ...string) any {
	var v any = m
	for _, k := range keys {
		mm, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = mm[k]
	}
	return v
}

// ruleDiff prints, per rule, the bundle's baseline replay count next to this replay's, plus
// the rules the operator expected to fire. It returns whether any expected rule did not fire.
func ruleDiff(w io.Writer, b *openBundle, ms []replayedMatch) bool {
	now := countMatches(ms)
	base := map[string]int{}
	if br, ok := get(b.Manifest, "detections", "replay", "by_rule").(map[string]any); ok {
		for k, v := range br {
			if f, ok := v.(float64); ok {
				base[k] = int(f)
			}
		}
	}
	live := map[string]int{}
	if lr, ok := get(b.Manifest, "detections", "recorded_by_rule").(map[string]any); ok {
		for k, v := range lr {
			if f, ok := v.(float64); ok {
				live[k] = int(f)
			}
		}
	}
	expected := map[string]bool{}
	if ex, ok := get(b.Manifest, "capture", "expected_rules").([]any); ok {
		for _, e := range ex {
			if s, ok := e.(string); ok {
				expected[s] = true
			}
		}
	}
	names := map[string]bool{}
	for _, m := range []map[string]int{now, base, live} {
		for k := range m {
			names[k] = true
		}
	}
	for k := range expected {
		names[k] = true
	}
	sorted := make([]string, 0, len(names))
	for k := range names {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)

	fmt.Fprintf(w, "%-44s %6s %8s %6s  %s\n", "rule", "live", "baseline", "now", "")
	missing := false
	for _, k := range sorted {
		note := ""
		switch {
		case expected[k] && now[k] == 0:
			note = "EXPECTED, NOT MATCHED"
			missing = true
		case expected[k]:
			note = "expected"
		case now[k] != base[k]:
			note = "changed"
		}
		fmt.Fprintf(w, "%-44s %6d %8d %6d  %s\n", k, live[k], base[k], now[k], note)
	}
	return missing
}
