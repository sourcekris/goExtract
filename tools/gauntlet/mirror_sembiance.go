package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	sembianceBaseURL   = "https://sembiance.com/fileFormatSamples/archive/"
	sembianceUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
)

// SembianceMirrorConfig controls polite mirroring of sembiance.com/fileFormatSamples/archive/.
type SembianceMirrorConfig struct {
	DestDir       string        // Default: <corpus>/sembiance
	Delay         time.Duration // Polite delay between requests (default: 1s)
	RateKBps      int           // Download throughput cap in KB/s (default: 1024; 0 = unlimited)
	MaxFileBytes  int64         // Skip files larger than this (default: 25 MiB; 0 = unlimited)
	MaxPerDir     int           // Cap files per directory (default: 0 = unlimited)
	Order         string        // "round-robin" (smallest per dir, breadth-first) or "smallest" (global smallest)
	FilterDir     string        // Optional substring filter on format directory name
	IndexOnly     bool          // Only crawl/update index.json and print size statistics
	RefreshIndex  bool          // Re-fetch already-indexed directories
	DryRun        bool          // Print exact skip/download plan without making download requests
	MaxFilesTotal int           // Optional cap on downloads in this invocation (0 = unlimited)
}

type SembianceFile struct {
	RawHref   string `json:"raw_href"`
	Name      string `json:"name"`
	LocalName string `json:"local_name"`
	Size      int64  `json:"size"`
	ModDate   string `json:"mod_date,omitempty"`
}

type SembianceDir struct {
	Name      string          `json:"name"`
	CrawledAt string          `json:"crawled_at,omitempty"`
	Files     []SembianceFile `json:"files,omitempty"`
}

type SembianceIndex struct {
	BaseURL   string                  `json:"base_url"`
	UpdatedAt string                  `json:"updated_at"`
	Dirs      map[string]SembianceDir `json:"dirs"`
}

var (
	// Matches nginx autoindex lines like:
	//   <a href="ALCHT.ACE">ALCHT.ACE</a>   14-Mar-2022 01:57   255
	//   <a href="ace/">ace/</a>             15-Oct-2023 14:59   -
	nginxLineRe = regexp.MustCompile(`(?i)<a\s+href="([^"]+)">[^<]*</a>\s+(\d{1,2}-[A-Za-z]{3}-\d{4}\s+\d{2}:\d{2})\s+(\d+|-)`)
)

func parseNginxIndex(htmlBody string) (dirs []string, files []SembianceFile) {
	seen := make(map[string]bool)
	for _, m := range nginxLineRe.FindAllStringSubmatch(htmlBody, -1) {
		href := m[1]
		modDate := strings.TrimSpace(m[2])
		sizeStr := strings.TrimSpace(m[3])
		if href == "../" || href == "./" || strings.HasPrefix(href, "?") || strings.HasPrefix(href, "/") || strings.Contains(href, "://") {
			continue
		}
		if seen[href] {
			continue
		}
		seen[href] = true
		if strings.HasSuffix(href, "/") || sizeStr == "-" {
			if strings.HasSuffix(href, "/") {
				dirs = append(dirs, strings.TrimSuffix(href, "/"))
			}
			continue
		}
		sz, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil {
			sz = -1
		}
		unesc, err := url.PathUnescape(href)
		if err != nil || unesc == "" {
			unesc = href
		}
		files = append(files, SembianceFile{
			RawHref: href,
			Name:    unesc,
			Size:    sz,
			ModDate: modDate,
		})
	}
	assignSafeLocalNames(files)
	return dirs, files
}

var winReservedNames = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true,
	"com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true,
	"lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

func sanitizeWinFileName(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r < 0x20 || r == 0x7f:
			b.WriteByte('_')
		case strings.ContainsRune(`<>:"/\|?*`, r):
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimRight(b.String(), ". ")
	if out == "" || out == "." || out == ".." {
		out = "unnamed"
	}
	base := out
	if dot := strings.IndexByte(out, '.'); dot >= 0 {
		base = out[:dot]
	}
	if winReservedNames[strings.ToLower(base)] {
		out = "_" + out
	}
	if len(out) > 180 {
		ext := filepath.Ext(out)
		if len(ext) > 16 {
			ext = ""
		}
		out = out[:180-len(ext)] + ext
	}
	return out
}

// assignSafeLocalNames assigns deterministic, Windows-safe, case-insensitive
// collision-free local filenames for all entries in a single directory.
func assignSafeLocalNames(files []SembianceFile) {
	// Sort by RawHref first so collision suffixes are 100% deterministic.
	order := make([]int, len(files))
	for i := range files {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool {
		return files[order[i]].RawHref < files[order[j]].RawHref
	})
	usedLower := make(map[string]bool, len(files))
	for _, idx := range order {
		cand := sanitizeWinFileName(files[idx].Name)
		low := strings.ToLower(cand)
		if usedLower[low] {
			sum := sha256.Sum256([]byte(files[idx].RawHref))
			tag := "_" + hex.EncodeToString(sum[:3])
			ext := filepath.Ext(cand)
			if len(ext) <= 16 && len(ext) < len(cand) {
				cand = cand[:len(cand)-len(ext)] + tag + ext
			} else {
				cand += tag
			}
			low = strings.ToLower(cand)
		}
		usedLower[low] = true
		files[idx].LocalName = cand
	}
}

func loadSembianceIndex(indexPath string) (*SembianceIndex, error) {
	idx := &SembianceIndex{
		BaseURL: sembianceBaseURL,
		Dirs:    make(map[string]SembianceDir),
	}
	raw, err := os.ReadFile(indexPath)
	if err != nil {
		if os.IsNotExist(err) {
			return idx, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(raw, idx); err != nil {
		return nil, err
	}
	if idx.Dirs == nil {
		idx.Dirs = make(map[string]SembianceDir)
	}
	return idx, nil
}

func saveSembianceIndex(indexPath string, idx *SembianceIndex) error {
	idx.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := os.MkdirAll(filepath.Dir(indexPath), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	tmp := indexPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, indexPath)
}

// politeClient enforces single-connection sequential pacing, jitter,
// exponential backoff on 429/5xx (honoring Retry-After), and bandwidth capping.
type politeClient struct {
	http     *http.Client
	delay    time.Duration
	rateBps  float64
	rng      *rand.Rand
	lastReq  time.Time
	madeReqs int
}

func newPoliteClient(delay time.Duration, rateKBps int) *politeClient {
	tr := &http.Transport{
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
		MaxConnsPerHost:     1,
		IdleConnTimeout:     60 * time.Second,
	}
	return &politeClient{
		http:    &http.Client{Transport: tr},
		delay:   delay,
		rateBps: float64(rateKBps) * 1024.0,
		rng:     rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func (p *politeClient) waitBeforeRequest(ctx context.Context) error {
	if p.madeReqs == 0 || p.delay <= 0 {
		p.madeReqs++
		p.lastReq = time.Now()
		return nil
	}
	// Add gentle 0..25% random jitter on top of base delay.
	jitter := time.Duration(p.rng.Int63n(int64(p.delay/4 + 1)))
	target := p.lastReq.Add(p.delay + jitter)
	wait := time.Until(target)
	if wait > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	p.madeReqs++
	p.lastReq = time.Now()
	return nil
}

func parseRetryAfter(h string) time.Duration {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0
	}
	if secs, err := strconv.Atoi(h); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(h); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func (p *politeClient) doWithBackoff(ctx context.Context, rawURL string) (*http.Response, error) {
	backoffs := []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second, 120 * time.Second}
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		if err := p.waitBeforeRequest(ctx); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", sembianceUserAgent)
		resp, err := p.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if attempt == len(backoffs) {
				return nil, err
			}
			fmt.Printf("  [backoff] network error on %s (%v); sleeping %s...\n", rawURL, err, backoffs[attempt])
			if err := sleepCtx(ctx, backoffs[attempt]); err != nil {
				return nil, err
			}
			continue
		}
		if resp.StatusCode == http.StatusOK {
			return resp, nil
		}
		status := resp.StatusCode
		retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
		resp.Body.Close()

		if status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable ||
			status == http.StatusBadGateway || status == http.StatusGatewayTimeout {
			if attempt == len(backoffs) {
				return nil, fmt.Errorf("HTTP %d after retries", status)
			}
			wait := backoffs[attempt]
			if retryAfter > wait {
				wait = retryAfter
			}
			fmt.Printf("  [backoff] HTTP %d on %s; sleeping %s...\n", status, rawURL, wait)
			if err := sleepCtx(ctx, wait); err != nil {
				return nil, err
			}
			continue
		}
		return nil, fmt.Errorf("HTTP %d", status)
	}
	return nil, errors.New("exhausted retries")
}

func (p *politeClient) getText(ctx context.Context, rawURL string, maxBytes int64) (string, error) {
	resp, err := p.doWithBackoff(ctx, rawURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// downloadFile streams rawURL to destPath atomically via destPath+".part",
// pacing reads at p.rateBps bytes/sec. Returns bytes written and body transfer duration.
func (p *politeClient) downloadFile(ctx context.Context, rawURL, destPath string, expectedSize, maxBytes int64) (int64, time.Duration, error) {
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return 0, 0, err
	}
	resp, err := p.doWithBackoff(ctx, rawURL)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()

	if maxBytes > 0 && resp.ContentLength > maxBytes {
		return 0, 0, fmt.Errorf("skipped: content-length %d > cap %d", resp.ContentLength, maxBytes)
	}

	partPath := destPath + ".part"
	f, err := os.Create(partPath)
	if err != nil {
		return 0, 0, err
	}
	cleanup := func() {
		f.Close()
		_ = os.Remove(partPath)
	}

	buf := make([]byte, 16*1024)
	var written int64
	start := time.Now()

	for {
		if ctx.Err() != nil {
			cleanup()
			return written, time.Since(start), ctx.Err()
		}
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if maxBytes > 0 && written+int64(n) > maxBytes {
				cleanup()
				return written, time.Since(start), fmt.Errorf("skipped: stream exceeded cap %d", maxBytes)
			}
			if _, werr := f.Write(buf[:n]); werr != nil {
				cleanup()
				return written, time.Since(start), werr
			}
			written += int64(n)

			// Smooth token-bucket pacing
			if p.rateBps > 0 {
				wantElapsed := time.Duration(float64(written) / p.rateBps * float64(time.Second))
				actualElapsed := time.Since(start)
				if wantElapsed > actualElapsed {
					if err := sleepCtx(ctx, wantElapsed-actualElapsed); err != nil {
						cleanup()
						return written, time.Since(start), err
					}
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			cleanup()
			return written, time.Since(start), rerr
		}
	}

	xferDur := time.Since(start)
	if err := f.Close(); err != nil {
		_ = os.Remove(partPath)
		return written, xferDur, err
	}
	if expectedSize >= 0 && written != expectedSize {
		// Nginx autoindex size is exact for static files; warn only if truncated unexpectedly.
		if resp.ContentLength >= 0 && written != resp.ContentLength {
			_ = os.Remove(partPath)
			return written, xferDur, fmt.Errorf("short download: got %d bytes, expected %d", written, resp.ContentLength)
		}
	}
	if err := os.Rename(partPath, destPath); err != nil {
		_ = os.Remove(partPath)
		return written, xferDur, err
	}
	return written, xferDur, nil
}

func formatDurationHuman(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	sec := int64(d.Round(time.Second) / time.Second)
	days := sec / 86400
	sec %= 86400
	hours := sec / 3600
	sec %= 3600
	mins := sec / 60
	sec %= 60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	case hours > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	case mins > 0:
		return fmt.Sprintf("%dm %ds", mins, sec)
	default:
		return fmt.Sprintf("%ds", sec)
	}
}

// estimateRemaining computes a hybrid ETA combining per-request delay/TTFB
// overhead with byte-transfer throughput so smallest-first ordering does not
// distort the estimate as file sizes grow.
func estimateRemaining(remFiles int, remBytes int64, delay time.Duration, rateKBps int, doneFiles int, doneBytes int64, totalOverhead, totalXfer time.Duration) (eta time.Duration, effectiveBps float64) {
	if remFiles <= 0 {
		return 0, 0
	}
	// 1. Per-file request overhead (delay + ~12.5% avg jitter + ~150ms HTTP RTT)
	priorOverhead := delay + delay/8 + 150*time.Millisecond
	avgOverhead := priorOverhead
	if doneFiles > 0 && totalOverhead > 0 {
		measured := totalOverhead / time.Duration(doneFiles)
		// Smooth blend over the first 10 files.
		w := float64(doneFiles) / 10.0
		if w > 1.0 {
			w = 1.0
		}
		avgOverhead = time.Duration((1-w)*float64(priorOverhead) + w*float64(measured))
	}

	// 2. Sustained transfer throughput (bytes/sec)
	priorBps := 2.0 * 1024 * 1024 // 2 MiB/s fallback when uncapped
	if rateKBps > 0 {
		priorBps = float64(rateKBps) * 1024.0
	}
	effectiveBps = priorBps
	if doneBytes >= 256<<10 && totalXfer >= 250*time.Millisecond {
		measuredBps := float64(doneBytes) / totalXfer.Seconds()
		if measuredBps > 0 {
			// Smooth blend up to 4 MiB transferred so small-file bursts don't skew ETA.
			w := float64(doneBytes) / float64(4<<20)
			if w > 1.0 {
				w = 1.0
			}
			effectiveBps = (1-w)*priorBps + w*measuredBps
		}
	}

	reqDur := time.Duration(remFiles) * avgOverhead
	xferDur := time.Duration(0)
	if remBytes > 0 && effectiveBps > 0 {
		xferDur = time.Duration((float64(remBytes) / effectiveBps) * float64(time.Second))
	}
	return reqDur + xferDur, effectiveBps
}

func formatBytesHuman(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.2f GiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func printIndexSummary(idx *SembianceIndex, maxFileBytes int64) {
	var totalFiles, eligibleFiles, overCapFiles int
	var totalBytes, eligibleBytes, overCapBytes int64
	buckets := []struct {
		label string
		max   int64
		count int
		bytes int64
	}{
		{"<= 64 KiB", 64 << 10, 0, 0},
		{"<= 1 MiB", 1 << 20, 0, 0},
		{"<= 10 MiB", 10 << 20, 0, 0},
		{"<= 25 MiB", 25 << 20, 0, 0},
		{"<= 100 MiB", 100 << 20, 0, 0},
		{"> 100 MiB", -1, 0, 0},
	}
	crawledDirs := 0
	for _, d := range idx.Dirs {
		if d.CrawledAt != "" {
			crawledDirs++
		}
		for _, f := range d.Files {
			sz := f.Size
			if sz < 0 {
				sz = 0
			}
			totalFiles++
			totalBytes += sz
			if maxFileBytes <= 0 || sz <= maxFileBytes {
				eligibleFiles++
				eligibleBytes += sz
			} else {
				overCapFiles++
				overCapBytes += sz
			}
			for i := range buckets {
				if buckets[i].max < 0 || sz <= buckets[i].max {
					buckets[i].count++
					buckets[i].bytes += sz
					break
				}
			}
		}
	}
	fmt.Printf("\n=== Sembiance Archive Index Summary ===\n")
	fmt.Printf("Directories: %d indexed / %d total\n", crawledDirs, len(idx.Dirs))
	fmt.Printf("Total files: %d (%s)\n", totalFiles, formatBytesHuman(totalBytes))
	if maxFileBytes > 0 {
		fmt.Printf("Eligible (<= %s): %d files (%s) | Skipped (> cap): %d files (%s)\n",
			formatBytesHuman(maxFileBytes), eligibleFiles, formatBytesHuman(eligibleBytes),
			overCapFiles, formatBytesHuman(overCapBytes))
	}
	fmt.Println("Size distribution:")
	for _, b := range buckets {
		fmt.Printf("  %-12s %6d files  (%s)\n", b.label, b.count, formatBytesHuman(b.bytes))
	}
}

func runMirrorSembiance(cfg SembianceMirrorConfig) error {
	if cfg.Delay <= 0 {
		cfg.Delay = 1 * time.Second
	}
	if cfg.Order == "" {
		cfg.Order = "round-robin"
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	indexPath := filepath.Join(cfg.DestDir, "index.json")
	filesRoot := filepath.Join(cfg.DestDir, "files")
	idx, err := loadSembianceIndex(indexPath)
	if err != nil {
		return fmt.Errorf("load index: %w", err)
	}

	pc := newPoliteClient(cfg.Delay, cfg.RateKBps)

	// Phase 1: Crawl top-level directory list (1 request) + any unindexed subdirectories.
	if len(idx.Dirs) == 0 || cfg.RefreshIndex {
		fmt.Printf("[Phase 1] Fetching top-level archive index: %s\n", sembianceBaseURL)
		topHTML, err := pc.getText(ctx, sembianceBaseURL, 8<<20)
		if err != nil {
			return fmt.Errorf("fetch top index: %w", err)
		}
		topDirs, _ := parseNginxIndex(topHTML)
		for _, dn := range topDirs {
			if _, exists := idx.Dirs[dn]; !exists {
				idx.Dirs[dn] = SembianceDir{Name: dn}
			}
		}
		if err := saveSembianceIndex(indexPath, idx); err != nil {
			return err
		}
		fmt.Printf("[Phase 1] Discovered %d format subdirectories.\n", len(idx.Dirs))
	}

	// Build sorted list of directories matching filter that need indexing.
	var dirNames []string
	for dn := range idx.Dirs {
		if cfg.FilterDir != "" && !strings.Contains(strings.ToLower(dn), strings.ToLower(cfg.FilterDir)) {
			continue
		}
		dirNames = append(dirNames, dn)
	}
	sort.Strings(dirNames)

	var toCrawl []string
	for _, dn := range dirNames {
		if cfg.RefreshIndex || idx.Dirs[dn].CrawledAt == "" {
			toCrawl = append(toCrawl, dn)
		}
	}

	if len(toCrawl) > 0 {
		est := time.Duration(len(toCrawl)) * (cfg.Delay + cfg.Delay/8 + 150*time.Millisecond)
		fmt.Printf("[Phase 1] Indexing %d/%d subdirectories (delay=%s, est ~%s; Ctrl+C safely checkpoints)...\n",
			len(toCrawl), len(dirNames), cfg.Delay, formatDurationHuman(est))
		crawlStart := time.Now()
		for i, dn := range toCrawl {
			if ctx.Err() != nil {
				_ = saveSembianceIndex(indexPath, idx)
				fmt.Printf("\nInterrupted during indexing at %d/%d. Progress saved to %s.\n", i, len(toCrawl), indexPath)
				return nil
			}
			dirURL := sembianceBaseURL + dn + "/"
			htmlBody, err := pc.getText(ctx, dirURL, 8<<20)
			if err != nil {
				if ctx.Err() != nil {
					_ = saveSembianceIndex(indexPath, idx)
					fmt.Printf("\nInterrupted during indexing at %d/%d. Progress saved to %s.\n", i, len(toCrawl), indexPath)
					return nil
				}
				fmt.Printf("  [warn] failed to index %s: %v\n", dn, err)
				continue
			}
			_, files := parseNginxIndex(htmlBody)
			idx.Dirs[dn] = SembianceDir{
				Name:      dn,
				CrawledAt: time.Now().UTC().Format(time.RFC3339),
				Files:     files,
			}
			if (i+1)%25 == 0 || i+1 == len(toCrawl) {
				if err := saveSembianceIndex(indexPath, idx); err != nil {
					return err
				}
				elapsed := time.Since(crawlStart)
				rem := len(toCrawl) - (i + 1)
				eta := time.Duration(rem) * (elapsed / time.Duration(i+1))
				pct := 100.0 * float64(i+1) / float64(len(toCrawl))
				fmt.Printf("  [%5.1f%%] indexed %d / %d dirs | elapsed %s | ETA ~%s (last: %s, %d files)\n",
					pct, i+1, len(toCrawl), formatDurationHuman(elapsed), formatDurationHuman(eta), dn, len(files))
			}
		}
	}

	printIndexSummary(idx, cfg.MaxFileBytes)
	if cfg.IndexOnly {
		return nil
	}

	// Phase 2: Build download plan (round-robin smallest-first or global smallest-first).
	type dlItem struct {
		dirName string
		file    SembianceFile
	}

	perDir := make([][]dlItem, 0, len(dirNames))
	for _, dn := range dirNames {
		d := idx.Dirs[dn]
		if len(d.Files) == 0 {
			continue
		}
		var list []dlItem
		for _, f := range d.Files {
			if cfg.MaxFileBytes > 0 && f.Size > cfg.MaxFileBytes {
				continue
			}
			list = append(list, dlItem{dirName: dn, file: f})
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].file.Size != list[j].file.Size {
				return list[i].file.Size < list[j].file.Size
			}
			return list[i].file.RawHref < list[j].file.RawHref
		})
		if cfg.MaxPerDir > 0 && len(list) > cfg.MaxPerDir {
			list = list[:cfg.MaxPerDir]
		}
		if len(list) > 0 {
			perDir = append(perDir, list)
		}
	}

	var queue []dlItem
	if cfg.Order == "smallest" {
		for _, list := range perDir {
			queue = append(queue, list...)
		}
		sort.Slice(queue, func(i, j int) bool {
			if queue[i].file.Size != queue[j].file.Size {
				return queue[i].file.Size < queue[j].file.Size
			}
			if queue[i].dirName != queue[j].dirName {
				return queue[i].dirName < queue[j].dirName
			}
			return queue[i].file.RawHref < queue[j].file.RawHref
		})
	} else {
		// Default "round-robin": round 0 takes the smallest file from every
		// directory, round 1 takes the 2nd smallest from every directory, etc.
		for round := 0; ; round++ {
			added := false
			for _, list := range perDir {
				if round < len(list) {
					queue = append(queue, list[round])
					added = true
				}
			}
			if !added {
				break
			}
		}
	}

	var alreadyHave, pendingCount int
	var alreadyBytes, pendingBytes int64
	var pending []dlItem
	for _, item := range queue {
		dest := filepath.Join(filesRoot, item.dirName, item.file.LocalName)
		if st, err := os.Stat(dest); err == nil && (item.file.Size < 0 || st.Size() == item.file.Size) {
			alreadyHave++
			alreadyBytes += st.Size()
			continue
		}
		pending = append(pending, item)
		pendingCount++
		if item.file.Size > 0 {
			pendingBytes += item.file.Size
		}
	}

	maxFileLabel := "unlimited"
	if cfg.MaxFileBytes > 0 {
		maxFileLabel = formatBytesHuman(cfg.MaxFileBytes)
	}
	rateLabel := "unlimited"
	if cfg.RateKBps > 0 {
		rateLabel = fmt.Sprintf("%d KB/s", cfg.RateKBps)
	}

	initETA, _ := estimateRemaining(pendingCount, pendingBytes, cfg.Delay, cfg.RateKBps, 0, 0, 0, 0)

	fmt.Printf("\n[Phase 2] Mirror plan (%s):\n", cfg.Order)
	fmt.Printf("          Already downloaded (skipped): %d files (%s)\n", alreadyHave, formatBytesHuman(alreadyBytes))
	fmt.Printf("          Remaining to download:        %d files (%s)\n", pendingCount, formatBytesHuman(pendingBytes))
	fmt.Printf("          Pacing: 1 connection, delay=%s, rate=%s, max-file=%s\n",
		cfg.Delay, rateLabel, maxFileLabel)
	if pendingCount > 0 {
		fmt.Printf("          Estimated time remaining:     ~%s\n", formatDurationHuman(initETA))
	}
	if cfg.DryRun {
		fmt.Println("Dry run complete — no files were downloaded.")
		return nil
	}
	if pendingCount == 0 {
		fmt.Println("Mirror is already up to date!")
		return nil
	}

	var downloaded, failed int
	var dlBytes, processedBytes int64
	var totalOverhead, totalXfer time.Duration
	start := time.Now()
	lastReport := start

	for i, item := range pending {
		if ctx.Err() != nil {
			break
		}
		if cfg.MaxFilesTotal > 0 && downloaded >= cfg.MaxFilesTotal {
			fmt.Printf("Reached -max-files limit (%d). Re-run to continue.\n", cfg.MaxFilesTotal)
			break
		}
		itemSize := item.file.Size
		if itemSize < 0 {
			itemSize = 0
		}
		dest := filepath.Join(filesRoot, item.dirName, item.file.LocalName)
		// Re-check right before download in case another process created it.
		if st, err := os.Stat(dest); err == nil && (item.file.Size < 0 || st.Size() == item.file.Size) {
			alreadyHave++
			processedBytes += itemSize
			continue
		}
		rawURL := sembianceBaseURL + item.dirName + "/" + item.file.RawHref

		itemStart := time.Now()
		n, xferDur, err := pc.downloadFile(ctx, rawURL, dest, item.file.Size, cfg.MaxFileBytes)
		itemDur := time.Since(itemStart)
		processedBytes += itemSize
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			failed++
			fmt.Printf("  [fail] %s/%s: %v\n", item.dirName, item.file.Name, err)
			continue
		}
		downloaded++
		dlBytes += n
		if itemDur > xferDur {
			totalOverhead += itemDur - xferDur
		}
		totalXfer += xferDur

		now := time.Now()
		if downloaded == 1 || downloaded%10 == 0 || now.Sub(lastReport) >= 5*time.Second || i+1 == len(pending) {
			lastReport = now
			elapsed := now.Sub(start)
			remFiles := len(pending) - (i + 1)
			remBytes := pendingBytes - processedBytes
			if remBytes < 0 {
				remBytes = 0
			}
			eta, bps := estimateRemaining(remFiles, remBytes, cfg.Delay, cfg.RateKBps, downloaded, dlBytes, totalOverhead, totalXfer)
			pct := 100.0 * float64(i+1) / float64(len(pending))
			fmt.Printf("  [%5.1f%%] %d/%d files | %s / %s | %s/s | elapsed %s | ETA ~%s | %s/%s (%s)\n",
				pct, i+1, len(pending), formatBytesHuman(dlBytes), formatBytesHuman(pendingBytes),
				formatBytesHuman(int64(bps)), formatDurationHuman(elapsed), formatDurationHuman(eta),
				item.dirName, item.file.LocalName, formatBytesHuman(n))
		}
	}

	if ctx.Err() != nil {
		fmt.Printf("\nPaused cleanly on interrupt: +%d files (%s) downloaded, %d failed (elapsed %s). Re-run to resume.\n",
			downloaded, formatBytesHuman(dlBytes), failed, formatDurationHuman(time.Since(start)))
		return nil
	}
	fmt.Printf("\nMirror run complete: +%d files (%s), %d already present, %d failed (elapsed %s).\n",
		downloaded, formatBytesHuman(dlBytes), alreadyHave, failed, formatDurationHuman(time.Since(start)))
	return nil
}
