package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/sourcekris/goExtract/internal/identify"
)

type wildCandidate struct {
	URL       string
	OrigName  string
	SourceTag string
}

var wildExtRe = regexp.MustCompile(`(?i)\.(lzh|lha|lzs|pma|hrx|shk|sdk|bny|bxy|dz|arc|zoo|sit|cpt|hqx|pit|bin|wad|grp|big|pak|mar|ace|uha|sqx|imp|sqz|hyp|lnx|sda|lzx|uu|uue|xxe|lbr|sq|sq2|zzz|crn|yyy|ain|amg|ar7|arg|arh|lg|arq|arx|asd|bli|bsa|car|caz|cmz|cpz|cru|dwc|egg|alz|eri|esp|far|f|ha|hap|isz|jar|jrc|kgb|lim|lza|lzz|md|mp3|mpc|nsk|paq|pft|put|q|qip|rarc|rax|rkv|sar|sky|shr|spk|tsc|uc|uc2|x|xie|xp3|yac|zar|zet|zpk|zpk2|edi|diet|ex_|dl_|tx_|kwj|z)$`)

func httpGetBytes(ctx context.Context, client *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "goExtract-gauntlet/0.4.7 (+https://github.com/sourcekris/goExtract)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("too large (%d > %d)", resp.ContentLength, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("exceeded maxBytes %d", maxBytes)
	}
	return data, nil
}

func discoverGitHubTree(ctx context.Context, client *http.Client, owner, repo, branch string, maxItems int) []wildCandidate {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/git/trees/%s?recursive=1", owner, repo, branch)
	body, err := httpGetBytes(ctx, client, apiURL, 8<<20)
	if err != nil {
		fmt.Printf("  [wild] github %s/%s skipped: %v\n", owner, repo, err)
		return nil
	}
	var tr struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
			Size int64  `json:"size"`
		} `json:"tree"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil
	}
	var out []wildCandidate
	for _, node := range tr.Tree {
		if node.Type != "blob" || node.Size == 0 || node.Size > 1<<20 {
			continue
		}
		if !wildExtRe.MatchString(node.Path) {
			continue
		}
		// Skip known intentionally invalid/error or empty-dir-only HRX test cases
		low := strings.ToLower(node.Path)
		if strings.Contains(low, "invalid") || strings.Contains(low, "corrupt") || strings.Contains(low, "bad") || strings.Contains(low, "error") ||
			strings.HasSuffix(low, "/directory.hrx") || strings.HasSuffix(low, "/complex-filenames.hrx") {
			continue
		}
		rawURL := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s/%s", owner, repo, branch, node.Path)
		out = append(out, wildCandidate{
			URL:       rawURL,
			OrigName:  path.Base(node.Path),
			SourceTag: fmt.Sprintf("gh:%s/%s", owner, repo),
		})
		if len(out) >= maxItems {
			break
		}
	}
	fmt.Printf("  [wild] github %s/%s: discovered %d candidates\n", owner, repo, len(out))
	return out
}

var hrefRe = regexp.MustCompile(`(?i)href="([^"]+)"`)

func discoverHTTPIndex(ctx context.Context, client *http.Client, baseURL, tag string, maxItems int) []wildCandidate {
	body, err := httpGetBytes(ctx, client, baseURL, 2<<20)
	if err != nil {
		fmt.Printf("  [wild] index %s skipped: %v\n", baseURL, err)
		return nil
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []wildCandidate
	for _, m := range hrefRe.FindAllStringSubmatch(string(body), -1) {
		href := m[1]
		if strings.HasPrefix(href, "#") || strings.HasPrefix(href, "?") || strings.Contains(href, "..") {
			continue
		}
		if !wildExtRe.MatchString(href) {
			continue
		}
		ref, err := url.Parse(href)
		if err != nil {
			continue
		}
		full := base.ResolveReference(ref).String()
		if seen[full] {
			continue
		}
		seen[full] = true
		out = append(out, wildCandidate{
			URL:       full,
			OrigName:  path.Base(ref.Path),
			SourceTag: tag,
		})
		if len(out) >= maxItems {
			break
		}
	}
	fmt.Printf("  [wild] index %s: discovered %d candidates\n", tag, len(out))
	return out
}

func discoverArchiveOrgItem(ctx context.Context, client *http.Client, itemID string, maxItems int) []wildCandidate {
	metaURL := fmt.Sprintf("https://archive.org/metadata/%s", itemID)
	body, err := httpGetBytes(ctx, client, metaURL, 16<<20)
	if err != nil {
		fmt.Printf("  [wild] archive.org/%s skipped: %v\n", itemID, err)
		return nil
	}
	var meta struct {
		Files []struct {
			Name string `json:"name"`
			Size string `json:"size"`
		} `json:"files"`
	}
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil
	}
	var out []wildCandidate
	for _, f := range meta.Files {
		if !wildExtRe.MatchString(f.Name) {
			continue
		}
		var sz int64
		_, _ = fmt.Sscanf(f.Size, "%d", &sz)
		if sz < 128 || sz > 1<<20 {
			continue
		}
		// URL-encode path segments cleanly
		segs := strings.Split(f.Name, "/")
		for i, s := range segs {
			segs[i] = url.PathEscape(s)
		}
		dlURL := fmt.Sprintf("https://archive.org/download/%s/%s", itemID, strings.Join(segs, "/"))
		out = append(out, wildCandidate{
			URL:       dlURL,
			OrigName:  path.Base(f.Name),
			SourceTag: "ia:" + itemID,
		})
		if len(out) >= maxItems {
			break
		}
	}
	fmt.Printf("  [wild] archive.org/%s: discovered %d candidates\n", itemID, len(out))
	return out
}

func runFetchWild(corpusDir string, workers int) error {
	cs, err := OpenCorpusStore(corpusDir)
	if err != nil {
		return err
	}
	if workers <= 0 {
		workers = 8
	}
	client := &http.Client{Timeout: 20 * time.Second}
	ctx := context.Background()

	var candidates []wildCandidate

	// 1. Open-source archiver public test suites on GitHub
	candidates = append(candidates, discoverGitHubTree(ctx, client, "fragglet", "lhasa", "master", 120)...)
	candidates = append(candidates, discoverGitHubTree(ctx, client, "google", "hrx", "master", 20)...)
	candidates = append(candidates, discoverGitHubTree(ctx, client, "fadden", "ciderpress2", "main", 25)...)
	candidates = append(candidates, discoverGitHubTree(ctx, client, "libarchive", "libarchive", "master", 30)...)

	// 2. Aminet Amiga (.lha & .lzx) — real historical Amiga archives
	candidates = append(candidates, discoverHTTPIndex(ctx, client, "https://aminet.net/util/arc/", "aminet:util/arc", 45)...)
	candidates = append(candidates, discoverHTTPIndex(ctx, client, "https://aminet.net/util/pack/", "aminet:util/pack", 45)...)
	candidates = append(candidates, discoverHTTPIndex(ctx, client, "https://aminet.net/util/cli/", "aminet:util/cli", 35)...)

	// 3. Zimmers.net Commodore 64 (.lnx, .sda, .arc)
	candidates = append(candidates, discoverHTTPIndex(ctx, client, "https://www.zimmers.net/anonftp/pub/cbm/c64/archivers/", "zimmers:archivers", 20)...)
	candidates = append(candidates, discoverHTTPIndex(ctx, client, "https://www.zimmers.net/anonftp/pub/cbm/c64/utilities/", "zimmers:utilities", 20)...)
	candidates = append(candidates, discoverHTTPIndex(ctx, client, "https://www.zimmers.net/anonftp/pub/cbm/c64/games/", "zimmers:games", 35)...)

	// 4. Internet Archive historical collections (Classic Mac Info-Mac, DOS Simtel/Garbo, etc.)
	candidates = append(candidates, discoverArchiveOrgItem(ctx, client, "info-mac-archive", 60)...)
	candidates = append(candidates, discoverArchiveOrgItem(ctx, client, "simtel-0593", 60)...)
	candidates = append(candidates, discoverArchiveOrgItem(ctx, client, "2012.11.24.ftp-garbo-mirror", 60)...)

	fmt.Printf("Total wild candidates discovered: %d. Downloading with %d workers (max 1 MiB/file, max 50/format)...\n", len(candidates), workers)

	type dlResult struct {
		cand wildCandidate
		data []byte
		id   string
	}
	jobs := make(chan wildCandidate, len(candidates))
	for _, c := range candidates {
		jobs <- c
	}
	close(jobs)

	resCh := make(chan dlResult, len(candidates))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				dctx, cancel := context.WithTimeout(ctx, 18*time.Second)
				data, err := httpGetBytes(dctx, client, c.URL, 1<<20)
				cancel()
				if err != nil || len(data) < 8 {
					continue
				}
				m, err := identify.Identify(bytes.NewReader(data), int64(len(data)), "mystery.bin", "")
				if err != nil {
					continue
				}
				if m.Kind != identify.KindNative {
					continue
				}
				resCh <- dlResult{cand: c, data: data, id: m.ID}
			}
		}()
	}
	wg.Wait()
	close(resCh)

	const maxPerFmt = 50
	perFmt := make(map[string]int)
	added := 0
	for r := range resCh {
		if perFmt[r.id] >= maxPerFmt {
			continue
		}
		ok, err := cs.Add(r.data, ManifestEntry{
			ExpectedKind:   "native",
			ExpectedFormat: r.id,
			Source:         "wild-online",
			Variant:        r.cand.SourceTag + ":" + r.cand.OrigName,
			OriginalName:   r.cand.OrigName,
			MatchMode:      "wild",
			SourceURL:      r.cand.URL,
		})
		if err == nil && ok {
			perFmt[r.id]++
			added++
		}
	}
	if err := cs.Save(); err != nil {
		return err
	}
	fmt.Printf("fetch-wild complete: +%d real-world wild archives across %d formats (total corpus: %d)\n",
		added, len(perFmt), len(cs.Entries()))
	for f, c := range perFmt {
		fmt.Printf("  wild %-14s +%d\n", f, c)
	}
	return nil
}
