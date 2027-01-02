package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sourcekris/goExtract/pkg/format"
)

// sembianceDirToFormat maps Sembiance /fileFormatSamples/archive/<dir>/ names
// (lowercase key) to canonical goExtract native format IDs where names differ.
// Exact lowercase matches to any registered format.ID() are resolved automatically.
var sembianceDirToFormat = map[string]string{
	"abeencoded":                     "abe",
	"acornspark":                     "spark",
	"adfffs":                         "adf",
	"afxcompresseddata":              "afx",
	"ageofempires3bar":               "aombar",
	"ageofmythologybar":              "aombar",
	"akt":                            "akt",
	"alduslzwcompresseddata":         "aldus",
	"alduszip":                       "aldus",
	"allegropackfile":                "allegro",
	"alzip":                          "alz",
	"amgcarchive":                    "amg",
	"amipack":                        "amipack",
	"appledouble":                    "appledouble",
	"applesingle":                    "applesingle",
	"ar":                             "ar",
	"ararchive":                      "ar",
	"arc":                            "gsarc",
	"arcfs":                          "arcfs",
	"arhangel":                       "arhangel",
	"artisoftinstallationpackage":    "artipack",
	"asdarchive":                     "asd",
	"atomikcruncher":                 "atomik",
	"bga":                            "bga",
	"binaryii":                       "binary2",
	"binhex":                         "binhex",
	"binscii":                        "binscii",
	"blakhole":                       "blakhole",
	"bloodlacecompressed":            "jfx1",
	"blorb":                          "blorb",
	"bsaarchive":                     "bsa",
	"btoaencoded":                    "btoa",
	"buildenginegroupgamearchive":    "grp",
	"bz2":                            "bzip2",
	"bzip2":                          "bzip2",
	"c64arc":                         "c64arc",
	"c64lbr":                         "c64lbr",
	"c64library":                     "c64lbr",
	"cazip":                          "caz",
	"cazipxp":                        "caz",
	"cebecompressexpandpacked":       "lzexe",
	"chieflz":                        "lzz",
	"chieflzarchive":                 "lza",
	"compact":                        "compact",
	"compactpro":                     "cpt",
	"compress":                       "compress",
	"compressedfilelibrary3":         "cfl3",
	"compressionworkshoparchive":     "cwf",
	"corkcompresseddata":             "cork",
	"cpio":                           "cpio",
	"cpmarc":                         "gsarc",
	"cpmhufarchive":                  "cpmhuf",
	"cpmlbr":                         "lbr",
	"cpshrink":                       "cpz",
	"crlzh":                          "crlzh",
	"crunch":                         "crunch",
	"crunchmania":                    "crm",
	"crush":                          "cru",
	"diet":                           "diet",
	"dietpacked":                     "diet",
	"diskexpress":                    "dskexp",
	"diskexpresssfx":                 "dskexp",
	"djarcarchive":                   "djarc",
	"dms":                            "dms",
	"doomwad":                        "wad",
	"dosbackupfile":                  "dosbackup",
	"dwcselfextracting":              "dwc",
	"dzip":                           "dzip",
	"eaarchive":                      "eaarch",
	"eabig":                          "big",
	"ediinstalllzs":                  "edipack",
	"ediinstalllzss2":                "edipack",
	"edipack":                        "edipack",
	"egg":                            "egg",
	"epocinstallationpackage":        "sis",
	"exepackpacked":                  "exepack",
	"far":                            "far",
	"fileimploder":                   "imploder",
	"fizarchive":                     "fiz",
	"foxsqzarchive":                  "foxsqz",
	"freeze":                         "freeze",
	"grp":                            "grp",
	"gz":                             "gzip",
	"gzip":                           "gzip",
	"ha":                             "ha",
	"hap":                            "hap",
	"hitarchive":                     "hit",
	"hmmpackfilegamearchive":         "hmm",
	"hmmsyspackfile":                 "hmm",
	"hpack":                          "hpack",
	"hrx":                            "hrx",
	"hyper":                          "hyp",
	"hyperarchive":                   "hyp",
	"imp":                            "imp",
	"installshieldinstallerarchive":  "instarch",
	"installshieldz":                 "isz",
	"jar":                            "zip", // Sembiance's jar/ contains Java JAR (ZIP) archives
	"jarcs":                          "jar",
	"jrchivesfx":                     "jrc",
	"kgb":                            "kgb",
	"kirikirixp3":                    "xp3",
	"lbr":                            "lbr",
	"lha":                            "lhark",
	"lharc":                          "lhark",
	"lhwarp":                         "lhwarp",
	"lifarchive":                     "lif",
	"limit":                          "lim",
	"lobcompressed":                  "lob",
	"logitechcompress":               "lgcompress",
	"lynx":                           "lynx",
	"lynxarchive":                    "lynx",
	"lza":                            "lza",
	"lzexepacked":                    "lzexe",
	"lzip":                           "lzip",
	"lzs":                            "lzs",
	"lzs221":                         "lzs221",
	"lzw":                            "lzw",
	"lzx":                            "lzx",
	"lzz":                            "lzz",
	"macbinary":                      "macbinary",
	"mdcd":                           "mdcd",
	"mediapaqdcf":                    "mediapaq",
	"microfoxput":                    "put",
	"mmfwarchive":                    "mmfw",
	"mozillamar":                     "mozmar",
	"mrnz":                           "mscompress",
	"msa":                            "msa",
	"mscompress":                     "mscompress",
	"mszp":                           "mszp",
	"musicmodulecompressed":          "mmcmp",
	"mwsqueeze":                      "mw",
	"nar":                            "nar",
	"neobookpacked":                  "gxlib",
	"nixarchive":                     "nar",
	"npack":                          "npack",
	"nsaarchive":                     "nsa",
	"nufx":                           "nufx",
	"oberonasciicoderarchive":        "oberon",
	"os2ftcomp":                      "os2pack",
	"os2installpackage":              "os2pack",
	"os2pack":                        "os2pack",
	"pack":                           "pack",
	"packdevdsq":                     "packdev",
	"packdir":                        "packdir",
	"packfire":                       "packfire",
	"packice":                        "packice",
	"packedpft":                      "pft",
	"packit":                         "packit",
	"pakleo":                         "pakleo",
	"pakleoselfextracting":           "pakleo",
	"palmqueryapplication":           "palmdb",
	"palmresource":                   "palmdb",
	"pc64":                           "pc64",
	"pcshrink":                       "pcshrink",
	"pcxlib":                         "pcxlib",
	"pma":                            "pma",
	"powerpack":                      "powerpacker",
	"powerplayermusiccruncher":       "pmc",
	"qfc":                            "qfc",
	"qrst":                           "qrst",
	"quakepak":                       "pak",
	"quantum":                        "q",
	"quarterdeckinstallationpacakge": "qip",
	"quasijarus":                     "compress",
	"quickfilecollection":            "qfc",
	"qwkmessages":                    "qwk",
	"rarc":                           "rarc",
	"redarchive":                     "red",
	"reduq":                          "reduq",
	"rkv":                            "rkv",
	"rnc":                            "rnc",
	"rncarchive":                     "rnca",
	"scocompress":                    "compress",
	"selectwarearchive":              "selectware",
	"selfdissolvingarchive":          "c64arc",
	"shrinkarchive":                  "shrink",
	"shrinkit":                       "nufx",
	"simsarchive":                    "far",
	"sit":                            "stuffit",
	"siva":                           "siva",
	"spark":                          "spark",
	"squash":                         "squash",
	"squeeze":                        "squeeze",
	"squeezeit":                      "sqz",
	"sqx":                            "sqx",
	"sqz":                            "sqz",
	"stc":                            "stc",
	"streamlinedesignsar":            "sar",
	"stuffit":                        "stuffit",
	"sunbar":                         "bar",
	"sunosbar":                       "bar",
	"sunpackagedatastream":           "sunpkg",
	"swagpacket":                     "swag",
	"tar":                            "tar",
	"tcarchive":                      "tc",
	"tnef":                           "tnef",
	"tpac":                           "tpac",
	"tscomp":                         "tsc",
	"ttcomp":                         "ttcomp",
	"turbopacker":                    "turbopacker",
	"uc2":                            "uc",
	"uharc":                          "uha",
	"ultracompressor2":               "uc",
	"unixarchiveold":                 "ar",
	"unixcompress":                   "compress",
	"unixpack":                       "pack",
	"uuencode":                       "uue",
	"vic2huffman":                    "vic2",
	"wad":                            "wad",
	"wad2gamearchive":                "wad",
	"warc":                           "warc",
	"wraptor":                        "wraptor",
	"wrp":                            "wrp",
	"xar":                            "xar",
	"xpk":                            "xpk",
	"xx34":                           "xx34",
	"xxencode":                       "xxe",
	"xz":                             "xz",
	"yac":                            "yac",
	"yacarchive":                     "yac",
	"yamazakizipper":                 "yz1",
	"yenc":                           "yenc",
	"zar":                            "zar",
	"zet":                            "zet",
	"zip":                            "zip",
	"zipit":                          "zip",
	"zoo":                            "zoo",
	"zoomdiskimage":                  "zoom",
	"zsoftpackage2":                  "zpk2",
}

func resolveExpectedFormat(dirName string, nativeIDs map[string]bool) string {
	low := strings.ToLower(dirName)
	if id, ok := sembianceDirToFormat[low]; ok && nativeIDs[id] {
		return id
	}
	if nativeIDs[low] {
		return low
	}
	return ""
}

type SembianceTestResult struct {
	Dir        string `json:"dir"`
	File       string `json:"file"`
	Size       int64  `json:"size"`
	ExpectedID string `json:"expected_id,omitempty"`
	GotKind    string `json:"got_kind"`
	GotID      string `json:"got_id,omitempty"`
	GotSource  string `json:"got_source,omitempty"`
	Status     string `json:"status"` // "PASS", "FAIL_TEST", "FAIL_IDENTIFY", "UNSUPPORTED_OK", "UNEXPECTED_NATIVE", "FAIL_PANIC", "FAIL_TIMEOUT", "FAIL_ZIPSLIP"
	Detail     string `json:"detail,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	ReproCmd   string `json:"repro_cmd,omitempty"`
}

func runTestSembiance(corpusDir, sembianceDir, binPath string, workers, timeoutSec int, filterDir string, doExtract bool) error {
	if sembianceDir == "" {
		sembianceDir = filepath.Join(corpusDir, "sembiance")
	}
	filesRoot := filepath.Join(sembianceDir, "files")
	if _, err := os.Stat(filesRoot); err != nil {
		return fmt.Errorf("sembiance mirror directory %s not found (run mirror-sembiance first): %w", filesRoot, err)
	}

	if binPath == "" {
		ext := ""
		if runtime.GOOS == "windows" {
			ext = ".exe"
		}
		binPath = filepath.Join(corpusDir, "work", "goextract"+ext)
		if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
			return err
		}
		fmt.Printf("Building %s...\n", binPath)
		_, stderr, code, _, err := runCmdTimeout(context.Background(), 90*time.Second, "go", "build", "-o", binPath, "./cmd/goextract")
		if err != nil || code != 0 {
			return fmt.Errorf("go build failed (code=%d, err=%v):\n%s", code, err, stderr)
		}
	}

	nativeIDs := make(map[string]bool)
	for _, f := range format.All() {
		nativeIDs[f.ID()] = true
	}

	type workItem struct {
		dir        string
		relFile    string
		absPath    string
		size       int64
		expectedID string
	}
	var items []workItem
	err := filepath.WalkDir(filesRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".part") {
			return nil
		}
		rel, err := filepath.Rel(filesRoot, p)
		if err != nil {
			return nil
		}
		parts := strings.SplitN(filepath.ToSlash(rel), "/", 2)
		if len(parts) < 2 {
			return nil
		}
		dirName := parts[0]
		if filterDir != "" && !strings.Contains(strings.ToLower(dirName), strings.ToLower(filterDir)) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		items = append(items, workItem{
			dir:        dirName,
			relFile:    parts[1],
			absPath:    p,
			size:       info.Size(),
			expectedID: resolveExpectedFormat(dirName, nativeIDs),
		})
		return nil
	})
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return fmt.Errorf("no mirrored samples found under %s", filesRoot)
	}

	if workers <= 0 {
		workers = 8
	}
	timeout := time.Duration(timeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	tmpRoot := filepath.Join(corpusDir, "work", "tmp")
	_ = os.MkdirAll(tmpRoot, 0o755)
	defer os.RemoveAll(tmpRoot)

	fmt.Printf("Testing %d mirrored Sembiance samples (%d workers, %s timeout, extract=%v)...\n",
		len(items), workers, timeout, doExtract)
	start := time.Now()

	jobs := make(chan workItem, len(items))
	for _, it := range items {
		jobs <- it
	}
	close(jobs)

	results := make([]SembianceTestResult, 0, len(items))
	var mu sync.Mutex
	var done int64
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range jobs {
				res := evalOneSembiance(binPath, tmpRoot, timeout, it.dir, it.relFile, it.absPath, it.size, it.expectedID, doExtract)
				mu.Lock()
				results = append(results, res)
				mu.Unlock()
				c := atomic.AddInt64(&done, 1)
				if c%100 == 0 || int(c) == len(items) {
					fmt.Printf("  progress: %d / %d\n", c, len(items))
				}
			}
		}()
	}
	wg.Wait()

	elapsed := time.Since(start)
	sort.Slice(results, func(i, j int) bool {
		if results[i].Dir != results[j].Dir {
			return results[i].Dir < results[j].Dir
		}
		return results[i].File < results[j].File
	})

	return writeSembianceReport(corpusDir, results, elapsed)
}

func evalOneSembiance(binPath, tmpRoot string, timeout time.Duration, dir, relFile, absPath string, size int64, expectedID string, doExtract bool) (res SembianceTestResult) {
	start := time.Now()
	res = SembianceTestResult{
		Dir:        dir,
		File:       relFile,
		Size:       size,
		ExpectedID: expectedID,
	}
	defer func() {
		res.DurationMs = time.Since(start).Milliseconds()
	}()

	ctx := context.Background()
	out, errOut, _, timedOut, err := runCmdTimeout(ctx, timeout, binPath, "identify", "--json", absPath)
	if timedOut {
		res.Status = "FAIL_TIMEOUT"
		res.Detail = "identify timed out"
		res.ReproCmd = fmt.Sprintf("%s identify --json %q", binPath, absPath)
		return res
	}
	if hasPanicOutput(out, errOut) {
		res.Status = "FAIL_PANIC"
		res.Detail = "panic in identify: " + truncateStr(errOut, 240)
		res.ReproCmd = fmt.Sprintf("%s identify --json %q", binPath, absPath)
		return res
	}
	if err != nil {
		res.Status = "FAIL_IDENTIFY"
		res.Detail = err.Error()
		return res
	}

	var rows []identifyRow
	if jsonErr := json.Unmarshal([]byte(out), &rows); jsonErr == nil && len(rows) > 0 {
		res.GotKind = rows[0].Match.Kind
		res.GotID = rows[0].Match.ID
		res.GotSource = rows[0].Match.Source
	}

	if res.GotKind != "native" {
		if expectedID != "" {
			res.Status = "FAIL_IDENTIFY"
			res.Detail = fmt.Sprintf("expected native/%s, got kind=%q id=%q", expectedID, res.GotKind, res.GotID)
			res.ReproCmd = fmt.Sprintf("%s identify %q", binPath, absPath)
			return res
		}
		res.Status = "UNSUPPORTED_OK"
		return res
	}

	// Identified as a native format — run full integrity test (and optional extract + Zip-Slip check).
	tOut, tErr, tCode, tTo, _ := runCmdTimeout(ctx, timeout, binPath, "test", absPath)
	if tTo {
		res.Status = "FAIL_TIMEOUT"
		res.Detail = fmt.Sprintf("test timed out (matched %s)", res.GotID)
		res.ReproCmd = fmt.Sprintf("%s test %q", binPath, absPath)
		return res
	}
	if hasPanicOutput(tOut, tErr) {
		res.Status = "FAIL_PANIC"
		res.Detail = fmt.Sprintf("panic in test (matched %s): %s", res.GotID, truncateStr(tErr, 240))
		res.ReproCmd = fmt.Sprintf("%s test %q", binPath, absPath)
		return res
	}

	if doExtract && tCode == 0 {
		tmpParent, _ := os.MkdirTemp(tmpRoot, "sembiance_ext_*")
		if tmpParent != "" {
			defer os.RemoveAll(tmpParent)
			tmpOut := filepath.Join(tmpParent, "out")
			_ = os.MkdirAll(tmpOut, 0o755)
			eOut, eErr, eCode, eTo, _ := runCmdTimeout(ctx, timeout, binPath, "extract", "-o", "-d", tmpOut, absPath)
			if eTo {
				res.Status = "FAIL_TIMEOUT"
				res.Detail = fmt.Sprintf("extract timed out (matched %s)", res.GotID)
				res.ReproCmd = fmt.Sprintf("%s extract -o -d out %q", binPath, absPath)
				return res
			}
			if hasPanicOutput(eOut, eErr) {
				res.Status = "FAIL_PANIC"
				res.Detail = fmt.Sprintf("panic in extract (matched %s): %s", res.GotID, truncateStr(eErr, 240))
				res.ReproCmd = fmt.Sprintf("%s extract -o -d out %q", binPath, absPath)
				return res
			}
			if entries, err := os.ReadDir(tmpParent); err == nil {
				for _, de := range entries {
					if de.Name() != "out" {
						res.Status = "FAIL_ZIPSLIP"
						res.Detail = fmt.Sprintf("Zip-Slip escape %q!", de.Name())
						res.ReproCmd = fmt.Sprintf("%s extract -o -d out %q", binPath, absPath)
						return res
					}
				}
			}
			if eCode != 0 {
				res.Status = "FAIL_TEST"
				res.Detail = fmt.Sprintf("extract exit=%d: %s", eCode, truncateStr(eErr, 200))
				res.ReproCmd = fmt.Sprintf("%s extract -o -d out %q", binPath, absPath)
				return res
			}
		}
	}

	if expectedID != "" {
		if res.GotID != expectedID {
			res.Status = "FAIL_IDENTIFY"
			res.Detail = fmt.Sprintf("matched native/%s instead of expected %s (test exit=%d)", res.GotID, expectedID, tCode)
			res.ReproCmd = fmt.Sprintf("%s identify %q", binPath, absPath)
			return res
		}
		if tCode != 0 {
			res.Status = "FAIL_TEST"
			res.Detail = fmt.Sprintf("test exit=%d: %s", tCode, truncateStr(tErr, 200))
			res.ReproCmd = fmt.Sprintf("%s test %q", binPath, absPath)
			return res
		}
		res.Status = "PASS"
		return res
	}

	// Unmapped Sembiance folder that matched a native format: record whether test passed or failed.
	res.Status = "UNEXPECTED_NATIVE"
	if tCode == 0 {
		res.Detail = fmt.Sprintf("matched native/%s (source=%s, test=PASS)", res.GotID, res.GotSource)
	} else {
		res.Detail = fmt.Sprintf("matched native/%s (source=%s, test=FAIL: %s)", res.GotID, res.GotSource, truncateStr(tErr, 140))
	}
	res.ReproCmd = fmt.Sprintf("%s test %q", binPath, absPath)
	return res
}

func writeSembianceReport(corpusDir string, results []SembianceTestResult, elapsed time.Duration) error {
	reportsDir := filepath.Join(corpusDir, "reports")
	if err := os.MkdirAll(reportsDir, 0o755); err != nil {
		return err
	}

	counts := make(map[string]int)
	type dirStat struct {
		dir        string
		expectedID string
		total      int
		pass       int
		failID     int
		failTest   int
		unexpected int
		panics     int
		timeouts   int
	}
	byDir := make(map[string]*dirStat)

	var panics, timeouts, zipSlips, nativeFails, unexpectedNative []SembianceTestResult
	for _, r := range results {
		counts[r.Status]++
		ds := byDir[r.Dir]
		if ds == nil {
			ds = &dirStat{dir: r.Dir, expectedID: r.ExpectedID}
			byDir[r.Dir] = ds
		}
		ds.total++
		switch r.Status {
		case "PASS":
			ds.pass++
		case "FAIL_IDENTIFY":
			ds.failID++
			nativeFails = append(nativeFails, r)
		case "FAIL_TEST":
			ds.failTest++
			nativeFails = append(nativeFails, r)
		case "UNEXPECTED_NATIVE":
			ds.unexpected++
			unexpectedNative = append(unexpectedNative, r)
		case "FAIL_PANIC":
			ds.panics++
			panics = append(panics, r)
		case "FAIL_TIMEOUT":
			ds.timeouts++
			timeouts = append(timeouts, r)
		case "FAIL_ZIPSLIP":
			zipSlips = append(zipSlips, r)
		}
	}

	var md strings.Builder
	md.WriteString("# Sembiance Wild Archive Evaluation Report\n\n")
	fmt.Fprintf(&md, "- **Total Tested:** %d across %d Sembiance folders\n", len(results), len(byDir))
	fmt.Fprintf(&md, "- **Mapped Native PASS:** %d | **FAIL_IDENTIFY:** %d | **FAIL_TEST:** %d\n",
		counts["PASS"], counts["FAIL_IDENTIFY"], counts["FAIL_TEST"])
	fmt.Fprintf(&md, "- **Unmapped Folders:** %d clean non-native (`UNSUPPORTED_OK`), %d matched a native format (`UNEXPECTED_NATIVE`)\n",
		counts["UNSUPPORTED_OK"], counts["UNEXPECTED_NATIVE"])
	fmt.Fprintf(&md, "- **Safety:** Panics: %d | Timeouts: %d | Zip-Slip: %d | Elapsed: %s\n\n",
		len(panics), len(timeouts), len(zipSlips), elapsed.Round(time.Millisecond))

	// Table 1: Mapped Native Folders
	var mappedDirs []*dirStat
	for _, ds := range byDir {
		if ds.expectedID != "" {
			mappedDirs = append(mappedDirs, ds)
		}
	}
	sort.Slice(mappedDirs, func(i, j int) bool { return mappedDirs[i].dir < mappedDirs[j].dir })
	if len(mappedDirs) > 0 {
		md.WriteString("## Mapped Native Formats\n\n")
		md.WriteString("| Sembiance Folder | goExtract ID | Pass | Fail ID | Fail Test | Total | Pass % |\n")
		md.WriteString("|---|---|---:|---:|---:|---:|---:|\n")
		for _, ds := range mappedDirs {
			pct := 100.0 * float64(ds.pass) / float64(ds.total)
			fmt.Fprintf(&md, "| `%s` | `%s` | %d | %d | %d | %d | %.1f%% |\n",
				ds.dir, ds.expectedID, ds.pass, ds.failID, ds.failTest, ds.total, pct)
		}
		md.WriteString("\n")
	}

	if len(panics) > 0 || len(zipSlips) > 0 {
		md.WriteString("## Critical Safety Issues (Panics / Zip-Slip)\n\n")
		for _, r := range append(panics, zipSlips...) {
			fmt.Fprintf(&md, "- **%s** `%s/%s`: %s (`%s`)\n", r.Status, r.Dir, r.File, r.Detail, r.ReproCmd)
		}
		md.WriteString("\n")
	}

	if len(nativeFails) > 0 {
		md.WriteString("## Mapped Format Failures (first 100)\n\n")
		lim := len(nativeFails)
		if lim > 100 {
			lim = 100
		}
		for _, r := range nativeFails[:lim] {
			fmt.Fprintf(&md, "- **%s** `%s/%s` (want `%s`): %s\n  - Repro: `%s`\n",
				r.Status, r.Dir, r.File, r.ExpectedID, r.Detail, r.ReproCmd)
		}
		md.WriteString("\n")
	}

	if len(unexpectedNative) > 0 {
		md.WriteString("## Unmapped Folders Matching a Native Format (Alias / False-Positive Audit, first 100)\n\n")
		lim := len(unexpectedNative)
		if lim > 100 {
			lim = 100
		}
		for _, r := range unexpectedNative[:lim] {
			fmt.Fprintf(&md, "- `%s/%s`: %s\n", r.Dir, r.File, r.Detail)
		}
		md.WriteString("\n")
	}

	mdPath := filepath.Join(reportsDir, "sembiance.md")
	jsonPath := filepath.Join(reportsDir, "sembiance.json")
	if err := os.WriteFile(mdPath, []byte(md.String()), 0o644); err != nil {
		return err
	}
	if jb, err := json.MarshalIndent(results, "", "  "); err == nil {
		_ = os.WriteFile(jsonPath, jb, 0o644)
	}

	fmt.Printf("\n=== SEMBIANCE TEST SUMMARY ===\n")
	fmt.Printf("Total: %d | Mapped PASS: %d | FailID: %d | FailTest: %d | Unmapped OK: %d | UnexpectedNative: %d\n",
		len(results), counts["PASS"], counts["FAIL_IDENTIFY"], counts["FAIL_TEST"],
		counts["UNSUPPORTED_OK"], counts["UNEXPECTED_NATIVE"])
	fmt.Printf("Panics: %d | Timeouts: %d | ZipSlip: %d | Elapsed: %s\n",
		len(panics), len(timeouts), len(zipSlips), elapsed.Round(time.Millisecond))
	fmt.Printf("Report written to: %s\n", mdPath)
	return nil
}
