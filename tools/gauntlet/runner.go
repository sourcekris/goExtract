package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

type identifyRow struct {
	File  string `json:"file"`
	Match struct {
		Kind   string `json:"kind"`
		ID     string `json:"id"`
		Name   string `json:"name"`
		Source string `json:"source"`
	} `json:"match"`
}

type RunResult struct {
	Entry      ManifestEntry `json:"entry"`
	Status     string        `json:"status"` // "PASS", "FAIL_IDENTIFY", "FAIL_LIST", "FAIL_TEST", "FAIL_EXTRACT", "FAIL_HASH", "FAIL_ZIPSLIP", "FAIL_PANIC", "FAIL_TIMEOUT", "FAIL_FALSE_POSITIVE"
	Detail     string        `json:"detail,omitempty"`
	GotKind    string        `json:"got_kind,omitempty"`
	GotID      string        `json:"got_id,omitempty"`
	DurationMs int64         `json:"duration_ms"`
	ReproCmd   string        `json:"repro_cmd,omitempty"`
}

func runCmdTimeout(ctx context.Context, timeout time.Duration, bin string, args ...string) (string, string, int, bool, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if cctx.Err() == context.DeadlineExceeded {
		return stdout.String(), stderr.String(), -1, true, cctx.Err()
	}
	exitCode := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			return stdout.String(), stderr.String(), -1, false, err
		}
	}
	return stdout.String(), stderr.String(), exitCode, false, nil
}

func hasPanicOutput(out, errOut string) bool {
	return strings.Contains(errOut, "panic:") || strings.Contains(out, "panic:") ||
		strings.Contains(errOut, "runtime error:")
}

func testOneEntry(binPath, corpusRoot string, timeout time.Duration, e ManifestEntry) (res RunResult) {
	start := time.Now()
	res = RunResult{Entry: e}
	blobAbs := filepath.Join(corpusRoot, filepath.FromSlash(e.BlobPath))
	defer func() {
		res.DurationMs = time.Since(start).Milliseconds()
	}()

	ctx := context.Background()

	// Step 1: identify --json (filename-blind for non-headerless formats)
	idArgs := []string{"identify", "--json"}
	if e.Headerless && e.ExpectedFormat != "" {
		// Headerless formats can be tested by extension (preserved on blob filename)
		// without needing -f.
	}
	idArgs = append(idArgs, blobAbs)
	out, errOut, code, timedOut, err := runCmdTimeout(ctx, timeout, binPath, idArgs...)
	if timedOut {
		res.Status = "FAIL_TIMEOUT"
		res.Detail = "identify timed out"
		res.ReproCmd = fmt.Sprintf("%s identify --json %s", binPath, blobAbs)
		return res
	}
	if hasPanicOutput(out, errOut) {
		res.Status = "FAIL_PANIC"
		res.Detail = "panic during identify: " + truncateStr(errOut, 240)
		res.ReproCmd = fmt.Sprintf("%s identify --json %s", binPath, blobAbs)
		return res
	}
	if err != nil {
		res.Status = "FAIL_IDENTIFY"
		res.Detail = fmt.Sprintf("exec error: %v", err)
		return res
	}

	var rows []identifyRow
	if jsonErr := json.Unmarshal([]byte(out), &rows); jsonErr == nil && len(rows) > 0 {
		res.GotKind = rows[0].Match.Kind
		res.GotID = rows[0].Match.ID
	}

	// Negative / adversarial controls
	if e.MatchMode == "negative" {
		switch e.ExpectedKind {
		case "system_package":
			if res.GotKind != "system" && res.GotKind != "system_package" {
				res.Status = "FAIL_FALSE_POSITIVE"
				res.Detail = fmt.Sprintf("system package %q got kind=%q id=%q (want system)", e.ExpectedFormat, res.GotKind, res.GotID)
				res.ReproCmd = fmt.Sprintf("%s identify %s", binPath, blobAbs)
				return res
			}
			// Verify extract prints "unsupported common system package format" and exits non-zero
			tmpBase := filepath.Join(corpusRoot, "work", "tmp")
			_ = os.MkdirAll(tmpBase, 0o755)
			tmpDir, _ := os.MkdirTemp(tmpBase, "gauntlet_sys_*")
			defer os.RemoveAll(tmpDir)
			eo, ee, ec, to, _ := runCmdTimeout(ctx, timeout, binPath, "extract", "-d", tmpDir, blobAbs)
			if to {
				res.Status = "FAIL_TIMEOUT"
				res.Detail = "extract timed out on system package"
				return res
			}
			if hasPanicOutput(eo, ee) {
				res.Status = "FAIL_PANIC"
				res.Detail = "panic on system package"
				return res
			}
			if ec == 0 || !strings.Contains(ee, "unsupported common system package format") {
				res.Status = "FAIL_IDENTIFY"
				res.Detail = fmt.Sprintf("expected unsupported system package error, got exit=%d stderr=%q", ec, truncateStr(ee, 160))
				return res
			}
			res.Status = "PASS"
			return res

		case "unknown":
			if res.GotKind == "native" {
				res.Status = "FAIL_FALSE_POSITIVE"
				res.Detail = fmt.Sprintf("non-archive noise falsely matched native format %q", res.GotID)
				res.ReproCmd = fmt.Sprintf("%s identify %s", binPath, blobAbs)
				return res
			}
			res.Status = "PASS"
			return res

		case "corrupt":
			// Must NOT panic, hang, OOM, or escape DestDir!
			tmpBase := filepath.Join(corpusRoot, "work", "tmp")
			_ = os.MkdirAll(tmpBase, 0o755)
			tmpParent, _ := os.MkdirTemp(tmpBase, "gauntlet_adv_*")
			defer os.RemoveAll(tmpParent)
			tmpOut := filepath.Join(tmpParent, "out")
			_ = os.MkdirAll(tmpOut, 0o755)
			exArgs := []string{"extract", "-d", tmpOut}
			if e.ExpectedFormat != "" {
				exArgs = append(exArgs, "-f", e.ExpectedFormat)
			}
			exArgs = append(exArgs, blobAbs)
			eo, ee, _, to, _ := runCmdTimeout(ctx, timeout, binPath, exArgs...)
			if to {
				res.Status = "FAIL_TIMEOUT"
				res.Detail = "adversarial input timed out"
				res.ReproCmd = fmt.Sprintf("%s %s", binPath, strings.Join(exArgs, " "))
				return res
			}
			if hasPanicOutput(eo, ee) {
				res.Status = "FAIL_PANIC"
				res.Detail = "panic on adversarial input: " + truncateStr(ee, 240)
				res.ReproCmd = fmt.Sprintf("%s %s", binPath, strings.Join(exArgs, " "))
				return res
			}
			// Check Zip-Slip: nothing created in tmpParent outside tmpOut!
			if entries, err := os.ReadDir(tmpParent); err == nil {
				for _, de := range entries {
					if de.Name() != "out" {
						res.Status = "FAIL_ZIPSLIP"
						res.Detail = fmt.Sprintf("file %q escaped DestDir!", de.Name())
						res.ReproCmd = fmt.Sprintf("%s %s", binPath, strings.Join(exArgs, " "))
						return res
					}
				}
			}
			res.Status = "PASS"
			return res
		}
	}

	// Native archive checks
	if code != 0 || res.GotKind != "native" || res.GotID != e.ExpectedFormat {
		res.Status = "FAIL_IDENTIFY"
		res.Detail = fmt.Sprintf("got kind=%q id=%q (exit=%d), want native/%q", res.GotKind, res.GotID, code, e.ExpectedFormat)
		res.ReproCmd = fmt.Sprintf("%s identify %s", binPath, blobAbs)
		return res
	}

	// Step 2: list
	lo, le, lc, lto, _ := runCmdTimeout(ctx, timeout, binPath, "list", blobAbs)
	if lto {
		res.Status = "FAIL_TIMEOUT"
		res.Detail = "list timed out"
		res.ReproCmd = fmt.Sprintf("%s list %s", binPath, blobAbs)
		return res
	}
	if hasPanicOutput(lo, le) {
		res.Status = "FAIL_PANIC"
		res.Detail = "panic during list: " + truncateStr(le, 240)
		res.ReproCmd = fmt.Sprintf("%s list %s", binPath, blobAbs)
		return res
	}
	if lc != 0 {
		res.Status = "FAIL_LIST"
		res.Detail = fmt.Sprintf("list exit=%d: %s", lc, truncateStr(le, 200))
		res.ReproCmd = fmt.Sprintf("%s list %s", binPath, blobAbs)
		return res
	}

	// Step 3: test
	toOut, toErr, tc, tto, _ := runCmdTimeout(ctx, timeout, binPath, "test", blobAbs)
	if tto {
		res.Status = "FAIL_TIMEOUT"
		res.Detail = "test timed out"
		res.ReproCmd = fmt.Sprintf("%s test %s", binPath, blobAbs)
		return res
	}
	if hasPanicOutput(toOut, toErr) {
		res.Status = "FAIL_PANIC"
		res.Detail = "panic during test: " + truncateStr(toErr, 240)
		res.ReproCmd = fmt.Sprintf("%s test %s", binPath, blobAbs)
		return res
	}
	if tc != 0 {
		res.Status = "FAIL_TEST"
		res.Detail = fmt.Sprintf("test exit=%d: %s", tc, truncateStr(toErr, 200))
		res.ReproCmd = fmt.Sprintf("%s test %s", binPath, blobAbs)
		return res
	}

	// Step 4: extract + SHA-256 verification
	tmpBase := filepath.Join(corpusRoot, "work", "tmp")
	_ = os.MkdirAll(tmpBase, 0o755)
	tmpParent, err := os.MkdirTemp(tmpBase, "gauntlet_ext_*")
	if err != nil {
		res.Status = "FAIL_EXTRACT"
		res.Detail = err.Error()
		return res
	}
	defer os.RemoveAll(tmpParent)
	tmpOut := filepath.Join(tmpParent, "out")
	_ = os.MkdirAll(tmpOut, 0o755)

	eo, ee, ec, eto, _ := runCmdTimeout(ctx, timeout, binPath, "extract", "-o", "-d", tmpOut, blobAbs)
	if eto {
		res.Status = "FAIL_TIMEOUT"
		res.Detail = "extract timed out"
		res.ReproCmd = fmt.Sprintf("%s extract -d ./out %s", binPath, blobAbs)
		return res
	}
	if hasPanicOutput(eo, ee) {
		res.Status = "FAIL_PANIC"
		res.Detail = "panic during extract: " + truncateStr(ee, 240)
		res.ReproCmd = fmt.Sprintf("%s extract -d ./out %s", binPath, blobAbs)
		return res
	}
	if ec != 0 {
		res.Status = "FAIL_EXTRACT"
		res.Detail = fmt.Sprintf("extract exit=%d: %s", ec, truncateStr(ee, 200))
		res.ReproCmd = fmt.Sprintf("%s extract -d ./out %s", binPath, blobAbs)
		return res
	}

	// Zip-Slip escape check
	if parentEntries, err := os.ReadDir(tmpParent); err == nil {
		for _, de := range parentEntries {
			if de.Name() != "out" {
				res.Status = "FAIL_ZIPSLIP"
				res.Detail = fmt.Sprintf("file %q escaped DestDir", de.Name())
				return res
			}
		}
	}

	// Collect extracted files
	gotFiles := make(map[string]ExpectedFile)
	_ = filepath.WalkDir(tmpOut, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(tmpOut, p)
		if err != nil {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		gotFiles[filepath.ToSlash(rel)] = ExpectedFile{
			Size:   int64(len(data)),
			SHA256: sha256Hex(data),
		}
		return nil
	})

	if err := verifyExtracted(e, gotFiles); err != nil {
		res.Status = "FAIL_HASH"
		res.Detail = err.Error()
		res.ReproCmd = fmt.Sprintf("%s extract -d ./out %s", binPath, blobAbs)
		return res
	}

	res.Status = "PASS"
	return res
}

func verifyExtracted(e ManifestEntry, got map[string]ExpectedFile) error {
	switch e.MatchMode {
	case "wild":
		if len(got) == 0 {
			return fmt.Errorf("wild archive extracted 0 files")
		}
		return nil

	case "single_content":
		if len(e.ExpectedFiles) == 0 {
			if len(got) == 0 {
				return fmt.Errorf("extracted 0 files")
			}
			return nil
		}
		if len(got) != 1 {
			return fmt.Errorf("expected 1 extracted file, got %d", len(got))
		}
		var want ExpectedFile
		for _, wf := range e.ExpectedFiles {
			want = wf
			break
		}
		for gn, gf := range got {
			if gf.SHA256 != want.SHA256 {
				return fmt.Errorf("file %q SHA-256 mismatch (got len=%d %s, want len=%d %s)",
					gn, gf.Size, gf.SHA256[:12], want.Size, want.SHA256[:12])
			}
		}
		return nil

	case "basename":
		if len(e.ExpectedFiles) == 0 {
			if len(got) == 0 {
				return fmt.Errorf("extracted 0 files")
			}
			return nil
		}
		gotByBase := make(map[string][]ExpectedFile)
		for gp, gf := range got {
			b := strings.ToLower(filepath.Base(gp))
			gotByBase[b] = append(gotByBase[b], gf)
		}
		for wp, wf := range e.ExpectedFiles {
			b := strings.ToLower(filepath.Base(wp))
			cands := gotByBase[b]
			matched := false
			for _, c := range cands {
				if c.SHA256 == wf.SHA256 {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("missing or hash-mismatch for %q (want len=%d %s)", wp, wf.Size, wf.SHA256[:12])
			}
		}
		return nil

	case "suffix":
		// Strict subdirectory suffix match: requires the full relative path (including
		// all parent subdirectories) to match as either an exact path or "/<relpath>"
		// suffix (for archivers like ACB/DWC/MDCD that prepend the working directory).
		if len(e.ExpectedFiles) == 0 {
			if len(got) == 0 {
				return fmt.Errorf("extracted 0 files")
			}
			return nil
		}
		gotLower := make(map[string]ExpectedFile, len(got))
		for gp, gf := range got {
			gotLower[strings.ToLower(strings.TrimLeft(gp, "/"))] = gf
		}
		for wp, wf := range e.ExpectedFiles {
			wantRel := strings.ToLower(strings.TrimLeft(wp, "/"))
			wantSuf := "/" + wantRel
			matched := false
			for gp, gf := range gotLower {
				if gp == wantRel || strings.HasSuffix(gp, wantSuf) {
					if gf.SHA256 != wf.SHA256 {
						return fmt.Errorf("file %q (matched %q) SHA-256 mismatch (got len=%d %s, want len=%d %s)",
							wp, gp, gf.Size, gf.SHA256[:12], wf.Size, wf.SHA256[:12])
					}
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("missing expected nested path suffix %q (got %d files)", wp, len(got))
			}
		}
		return nil

	default: // "exact" (case-insensitive normalized path)
		if len(e.ExpectedFiles) == 0 {
			if len(got) == 0 {
				return fmt.Errorf("extracted 0 files")
			}
			return nil
		}
		gotLower := make(map[string]ExpectedFile, len(got))
		for gp, gf := range got {
			gotLower[strings.ToLower(strings.TrimLeft(gp, "/"))] = gf
		}
		for wp, wf := range e.ExpectedFiles {
			key := strings.ToLower(strings.TrimLeft(wp, "/"))
			gf, ok := gotLower[key]
			if !ok {
				return fmt.Errorf("missing expected file %q (got %d files)", wp, len(got))
			}
			if gf.SHA256 != wf.SHA256 {
				return fmt.Errorf("file %q SHA-256 mismatch (got len=%d %s, want len=%d %s)",
					wp, gf.Size, gf.SHA256[:12], wf.Size, wf.SHA256[:12])
			}
		}
		return nil
	}
}

func truncateStr(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", " "))
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func runGauntlet(corpusRoot, binPath string, workers int, timeoutSec int, filterFormat, filterSource string) error {
	cs, err := OpenCorpusStore(corpusRoot)
	if err != nil {
		return err
	}
	if binPath == "" {
		// Build fresh goextract binary into corpus/work/goextract.exe
		workDir := filepath.Join(corpusRoot, "work")
		_ = os.MkdirAll(workDir, 0o755)
		ext := ""
		if runtime.GOOS == "windows" {
			ext = ".exe"
		}
		binPath = filepath.Join(workDir, "goextract"+ext)
		fmt.Printf("Building %s...\n", binPath)
		cmd := exec.Command("go", "build", "-o", binPath, "./cmd/goextract")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("go build goextract: %w", err)
		}
	}

	var entries []ManifestEntry
	for _, e := range cs.Entries() {
		if filterFormat != "" && e.ExpectedFormat != filterFormat {
			continue
		}
		if filterSource != "" && !strings.HasPrefix(e.Source, filterSource) {
			continue
		}
		entries = append(entries, e)
	}
	if len(entries) == 0 {
		return fmt.Errorf("no corpus entries matched (total in manifest: %d)", len(cs.Entries()))
	}

	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers > 8 {
			workers = 8
		}
	}
	timeout := time.Duration(timeoutSec) * time.Second
	fmt.Printf("Running gauntlet on %d archives (%d workers, %ds timeout)...\n", len(entries), workers, timeoutSec)

	startAll := time.Now()
	jobs := make(chan int, len(entries))
	results := make([]RunResult, len(entries))
	for i := range entries {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				r := testOneEntry(binPath, corpusRoot, timeout, entries[idx])
				results[idx] = r
				mu.Lock()
				done++
				if done%100 == 0 || done == len(entries) {
					fmt.Printf("  progress: %d / %d\n", done, len(entries))
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(startAll)

	return writeGauntletReports(corpusRoot, results, elapsed)
}

func writeGauntletReports(corpusRoot string, results []RunResult, elapsed time.Duration) error {
	repDir := filepath.Join(corpusRoot, "reports")
	if err := os.MkdirAll(repDir, 0o755); err != nil {
		return err
	}

	// JSON report
	jsonBytes, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return err
	}
	_ = os.WriteFile(filepath.Join(repDir, "latest.json"), jsonBytes, 0o644)

	// Aggregate stats
	statusCounts := make(map[string]int)
	sourcePass := make(map[string]int)
	sourceTotal := make(map[string]int)
	fmtPass := make(map[string]int)
	fmtTotal := make(map[string]int)
	var failures []RunResult
	var latencies []int64

	for _, r := range results {
		statusCounts[r.Status]++
		sourceTotal[r.Entry.Source]++
		key := r.Entry.ExpectedFormat
		if key == "" {
			key = "[" + r.Entry.ExpectedKind + "]"
		}
		fmtTotal[key]++
		latencies = append(latencies, r.DurationMs)
		if r.Status == "PASS" {
			sourcePass[r.Entry.Source]++
			fmtPass[key]++
		} else {
			failures = append(failures, r)
		}
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p50 := latencies[len(latencies)/2]
	p95 := latencies[(len(latencies)*95)/100]
	maxLat := latencies[len(latencies)-1]

	passCount := statusCounts["PASS"]
	passPct := 100.0 * float64(passCount) / float64(len(results))

	var md bytes.Buffer
	fmt.Fprintf(&md, "# goExtract Gauntlet Report\n\n")
	fmt.Fprintf(&md, "- **Total Tested:** %d\n", len(results))
	fmt.Fprintf(&md, "- **Passed:** %d (%.2f%%)\n", passCount, passPct)
	fmt.Fprintf(&md, "- **Failed:** %d\n", len(failures))
	fmt.Fprintf(&md, "- **Panics:** %d | **Timeouts:** %d | **Zip-Slip Escapes:** %d | **False Positives:** %d\n",
		statusCounts["FAIL_PANIC"], statusCounts["FAIL_TIMEOUT"], statusCounts["FAIL_ZIPSLIP"], statusCounts["FAIL_FALSE_POSITIVE"])
	fmt.Fprintf(&md, "- **Elapsed:** %s | **Per-archive Latency:** p50=%dms, p95=%dms, max=%dms\n\n",
		elapsed.Round(time.Millisecond), p50, p95, maxLat)

	fmt.Fprintf(&md, "## Breakdown by Source\n\n| Source | Passed | Total | Pass %% |\n|---|---:|---:|---:|\n")
	var srcs []string
	for s := range sourceTotal {
		srcs = append(srcs, s)
	}
	sort.Strings(srcs)
	for _, s := range srcs {
		p := sourcePass[s]
		tot := sourceTotal[s]
		fmt.Fprintf(&md, "| `%s` | %d | %d | %.1f%% |\n", s, p, tot, 100.0*float64(p)/float64(tot))
	}

	fmt.Fprintf(&md, "\n## Breakdown by Format (%d buckets)\n\n| Format | Passed | Total | Pass %% |\n|---|---:|---:|---:|\n", len(fmtTotal))
	var fmts []string
	for k := range fmtTotal {
		fmts = append(fmts, k)
	}
	sort.Strings(fmts)
	for _, k := range fmts {
		p := fmtPass[k]
		tot := fmtTotal[k]
		fmt.Fprintf(&md, "| `%s` | %d | %d | %.1f%% |\n", k, p, tot, 100.0*float64(p)/float64(tot))
	}

	if len(failures) > 0 {
		fmt.Fprintf(&md, "\n## Failures (%d)\n\n", len(failures))
		limit := len(failures)
		if limit > 150 {
			limit = 150
		}
		for i := 0; i < limit; i++ {
			f := failures[i]
			fmt.Fprintf(&md, "- **%s** `%s` (fmt=`%s`, src=`%s`, var=`%s`): %s\n",
				f.Status, f.Entry.ID, f.Entry.ExpectedFormat, f.Entry.Source, f.Entry.Variant, f.Detail)
			if f.ReproCmd != "" {
				fmt.Fprintf(&md, "  - Repro: `%s`\n", f.ReproCmd)
			}
		}
		if len(failures) > limit {
			fmt.Fprintf(&md, "\n_(showing first %d of %d failures; see `latest.json` for full list)_\n", limit, len(failures))
		}
	}

	repPath := filepath.Join(repDir, "latest.md")
	if err := os.WriteFile(repPath, md.Bytes(), 0o644); err != nil {
		return err
	}

	fmt.Printf("\n=== GAUNTLET SUMMARY ===\n")
	fmt.Printf("Total: %d | PASS: %d (%.2f%%) | FAIL: %d | Panics: %d | Timeouts: %d | ZipSlip: %d | FalsePos: %d\n",
		len(results), passCount, passPct, len(failures),
		statusCounts["FAIL_PANIC"], statusCounts["FAIL_TIMEOUT"], statusCounts["FAIL_ZIPSLIP"], statusCounts["FAIL_FALSE_POSITIVE"])
	fmt.Printf("Latency: p50=%dms p95=%dms max=%dms | Elapsed: %s\n", p50, p95, maxLat, elapsed.Round(time.Millisecond))
	fmt.Printf("Report written to: %s\n", repPath)
	return nil
}
