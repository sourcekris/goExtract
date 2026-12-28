package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ExpectedFile records exact size and SHA-256 ground truth for an extracted file.
type ExpectedFile struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// ManifestEntry describes a single corpus artifact and its verification oracle.
type ManifestEntry struct {
	ID             string                  `json:"id"`
	BlobPath       string                  `json:"blob_path"` // relative to corpusDir, e.g. blobs/00001_ab12cd34ef56.bin
	ExpectedKind   string                  `json:"expected_kind"`   // "native", "system_package", "unknown", "unsupported_legacy", "corrupt"
	ExpectedFormat string                  `json:"expected_format"` // format ID (e.g. "sqx", "zip", "")
	Source         string                  `json:"source"`          // "harvest-local", "harvest-uniextract", "harvest-golden", "gen-native", "gen-win32", "gen-dosbox", "gen-wsl", "wild-online", "neg-system", "neg-noise", "neg-corrupt", "neg-zipslip", "neg-bomb"
	Variant        string                  `json:"variant,omitempty"`
	PayloadProfile string                  `json:"payload_profile,omitempty"`
	OriginalName   string                  `json:"original_name,omitempty"`
	Headerless     bool                    `json:"headerless,omitempty"`
	MatchMode      string                  `json:"match_mode"` // "exact", "basename", "single_content", "wild", "negative"
	ExpectedFiles  map[string]ExpectedFile `json:"expected_files,omitempty"`
	SourceURL      string                  `json:"source_url,omitempty"`
	SHA256         string                  `json:"sha256"`
	Size           int64                   `json:"size"`
}

// CorpusStore manages deduplicated blob storage and manifest.jsonl persistence.
type CorpusStore struct {
	Root    string
	BlobDir string
	entries []ManifestEntry
	byHash  map[string]int
}

func OpenCorpusStore(root string) (*CorpusStore, error) {
	blobDir := filepath.Join(root, "blobs")
	if err := os.MkdirAll(blobDir, 0o755); err != nil {
		return nil, err
	}
	cs := &CorpusStore{
		Root:    root,
		BlobDir: blobDir,
		byHash:  make(map[string]int),
	}
	mPath := filepath.Join(root, "manifest.jsonl")
	f, err := os.Open(mPath)
	if err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var e ManifestEntry
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				return nil, fmt.Errorf("parse manifest line: %w", err)
			}
			key := dedupKey(e.SHA256, e.ExpectedFormat, e.ExpectedKind)
			cs.byHash[key] = len(cs.entries)
			cs.entries = append(cs.entries, e)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return cs, nil
}

func dedupKey(hash, fmtID, kind string) string {
	return hash + "|" + kind + "|" + fmtID
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Add stores data under an opaque content-addressed filename (or keeps extension
// ONLY for headerless formats) and records the entry if not already present.
func (cs *CorpusStore) Add(data []byte, e ManifestEntry) (bool, error) {
	hash := sha256Hex(data)
	key := dedupKey(hash, e.ExpectedFormat, e.ExpectedKind)
	if _, exists := cs.byHash[key]; exists {
		return false, nil
	}
	idx := len(cs.entries) + 1
	ext := ".bin"
	if e.Headerless && e.OriginalName != "" {
		if oe := filepath.Ext(e.OriginalName); oe != "" {
			ext = strings.ToLower(oe)
		}
	}
	id := fmt.Sprintf("%05d_%s", idx, hash[:12])
	relPath := filepath.ToSlash(filepath.Join("blobs", id+ext))
	absPath := filepath.Join(cs.Root, filepath.FromSlash(relPath))
	if err := os.WriteFile(absPath, data, 0o644); err != nil {
		return false, err
	}
	e.ID = id
	e.BlobPath = relPath
	e.SHA256 = hash
	e.Size = int64(len(data))
	cs.byHash[key] = len(cs.entries)
	cs.entries = append(cs.entries, e)
	return true, nil
}

// Save writes manifest.jsonl atomically.
func (cs *CorpusStore) Save() error {
	mPath := filepath.Join(cs.Root, "manifest.jsonl")
	tmpPath := mPath + ".tmp"
	f, err := os.Create(tmpPath)
	if err != nil {
		return err
	}
	bw := bufio.NewWriter(f)
	for _, e := range cs.entries {
		b, err := json.Marshal(e)
		if err != nil {
			f.Close()
			return err
		}
		_, _ = bw.Write(b)
		_ = bw.WriteByte('\n')
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, mPath)
}

func (cs *CorpusStore) Entries() []ManifestEntry {
	return cs.entries
}

// PayloadFile represents one input file inside a synthetic payload profile.
type PayloadFile struct {
	RelPath string // slash-separated, e.g. "README.TXT" or "SUB1/DATA.BIN"
	Data    []byte
}

// PayloadProfile is a named deterministic set of input files for packing.
type PayloadProfile struct {
	Name  string
	Files []PayloadFile
}

func (p PayloadProfile) ExpectedMap() map[string]ExpectedFile {
	m := make(map[string]ExpectedFile, len(p.Files))
	for _, f := range p.Files {
		m[f.RelPath] = ExpectedFile{
			Size:   int64(len(f.Data)),
			SHA256: sha256Hex(f.Data),
		}
	}
	return m
}

// WriteToDir materializes the payload files into dir for external packers.
func (p PayloadProfile) WriteToDir(dir string) ([]string, error) {
	var paths []string
	for _, f := range p.Files {
		dst := filepath.Join(dir, filepath.FromSlash(f.RelPath))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dst, f.Data, 0o644); err != nil {
			return nil, err
		}
		paths = append(paths, f.RelPath)
	}
	sort.Strings(paths)
	return paths, nil
}

// BuildPayloadProfiles returns the 7 deterministic synthetic payload profiles
// designed to stress every codec branch (empty, tiny, prose, sliding-window
// wraparound, structured binary/PCM/x86 filters, high-entropy random, and
// nested multi-file directory trees).
func BuildPayloadProfiles() map[string]PayloadProfile {
	rng := rand.New(rand.NewSource(20261227))

	// 1. empty (0 bytes)
	empty := PayloadProfile{
		Name:  "empty",
		Files: []PayloadFile{{RelPath: "EMPTY.DAT", Data: nil}},
	}

	// 2. tiny (5 bytes)
	tiny := PayloadProfile{
		Name:  "tiny",
		Files: []PayloadFile{{RelPath: "TINY.TXT", Data: []byte("Hi42!")}},
	}

	// 3. ascii_text (~16 KiB prose + source code)
	var txt bytes.Buffer
	paragraph := "The quick brown fox jumps over the lazy dog while goExtract verifies 104 legacy archive formats.\n" +
		"func decompress(src []byte) ([]byte, error) { return lz77Decode(src, 32768) }\n" +
		"1994-12-31 MS-DOS / Amiga / Classic Mac / Apple II / Commodore 64 preservation suite.\n\n"
	for i := 0; txt.Len() < 16384; i++ {
		fmt.Fprintf(&txt, "[%04d] %s", i, paragraph)
	}
	asciiText := PayloadProfile{
		Name:  "ascii_text",
		Files: []PayloadFile{{RelPath: "STORY.TXT", Data: txt.Bytes()[:16384]}},
	}

	// 4. highly_compressible (~72 KiB repeating patterns, RLE90 runs, long matches >64 KiB)
	var rep bytes.Buffer
	rep.Write(bytes.Repeat([]byte{0x90}, 200)) // RLE90 literal escape stress
	rep.Write(bytes.Repeat([]byte{'A'}, 1024))
	pattern := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_goExtract_LZ77_WindowWrap_")
	for rep.Len() < 73728 {
		rep.Write(pattern)
		if rep.Len()%4096 < len(pattern) {
			rep.Write(bytes.Repeat([]byte{byte(rep.Len() / 4096)}, 64))
		}
	}
	highlyComp := PayloadProfile{
		Name:  "highly_compressible",
		Files: []PayloadFile{{RelPath: "REPEAT.DAT", Data: rep.Bytes()[:73728]}},
	}

	// 5. binary_structured (~48 KiB synthetic x86 E8/E9 calls + 16-bit PCM wave + RGB ramp)
	binData := make([]byte, 49152)
	// First 16 KiB: synthetic x86 code with E8/E9 relative jumps
	for i := 0; i < 16384; i++ {
		if i%17 == 0 && i+5 < 16384 {
			binData[i] = 0xE8
			binData[i+1] = byte(i & 0xff)
			binData[i+2] = byte((i >> 8) & 0xff)
			binData[i+3] = 0x00
			binData[i+4] = 0x00
			i += 4
		} else {
			binData[i] = byte((i*7 + 13) & 0xff)
		}
	}
	// Next 16 KiB: smooth 16-bit delta-friendly ramp/triangle wave
	for i := 0; i < 8192; i++ {
		v := uint16((i % 256) * 250)
		binData[16384+i*2] = byte(v)
		binData[16384+i*2+1] = byte(v >> 8)
	}
	// Last 16 KiB: 24-bit RGB gradient
	for i := 0; i < 16384; i += 3 {
		binData[32768+i] = byte(i & 0xff)
		if i+1 < 16384 {
			binData[32768+i+1] = byte((i / 3) & 0xff)
		}
		if i+2 < 16384 {
			binData[32768+i+2] = byte(255 - (i & 0xff))
		}
	}
	binStruct := PayloadProfile{
		Name:  "binary_structured",
		Files: []PayloadFile{{RelPath: "MEDIA.BIN", Data: binData}},
	}

	// 6. incompressible (~12 KiB PRNG high-entropy bytes)
	rndData := make([]byte, 12288)
	rng.Read(rndData)
	incomp := PayloadProfile{
		Name:  "incompressible",
		Files: []PayloadFile{{RelPath: "RANDOM.BIN", Data: rndData}},
	}

	// 7. multi_nested (6 files across nested directories, mixed types & sizes)
	subRand := make([]byte, 2048)
	rng.Read(subRand)
	multiNested := PayloadProfile{
		Name: "multi_nested",
		Files: []PayloadFile{
			{RelPath: "README.TXT", Data: asciiText.Files[0].Data[:4096]},
			{RelPath: "ZERO.DAT", Data: nil},
			{RelPath: "SUBA/ALPHA.TXT", Data: bytes.Repeat([]byte("Alpha nested text payload!\n"), 120)},
			{RelPath: "SUBA/RAND.BIN", Data: subRand},
			{RelPath: "SUBB/DEEP/SAME.TXT", Data: []byte("Deep nested file with duplicate basename.\n")},
			{RelPath: "SUBA/SAME.TXT", Data: []byte("Sibling nested file with same basename.\n")},
		},
	}

	// 8. multi_flat (4 flat 8.3 files in root dir — ideal for DOS archivers without subdir mode)
	multiFlat := PayloadProfile{
		Name: "multi_flat",
		Files: []PayloadFile{
			{RelPath: "FILE1.TXT", Data: asciiText.Files[0].Data[:6144]},
			{RelPath: "FILE2.DAT", Data: highlyComp.Files[0].Data[:16384]},
			{RelPath: "FILE3.BIN", Data: subRand},
			{RelPath: "FILE4.TIN", Data: []byte("Short!")},
		},
	}

	// 9. multi_nested_unique (3 files >= 2.5 KiB across 3 directory levels with unique
	// 8.3 basenames — works for ACB which rejects tiny files and DWC/MDCD).
	multiNestedUnique := PayloadProfile{
		Name: "multi_nested_unique",
		Files: []PayloadFile{
			{RelPath: "README.TXT", Data: asciiText.Files[0].Data[:2560]},
			{RelPath: "SUBA/ALPHA.TXT", Data: bytes.Repeat([]byte("Alpha unique nested payload line!\r\n"), 80)},
			{RelPath: "SUBB/DEEP/BETA.TXT", Data: bytes.Repeat([]byte("Deep beta unique nested payload!\r\n"), 80)},
		},
	}

	// 10. multi_nested_nonempty (same nested tree as multi_nested without 0-byte file,
	// for archivers like HYPER 2.6 and RAX 1.02 that intentionally skip 0-byte inputs).
	multiNestedNonEmpty := PayloadProfile{
		Name: "multi_nested_nonempty",
		Files: []PayloadFile{
			{RelPath: "README.TXT", Data: asciiText.Files[0].Data[:4096]},
			{RelPath: "SUBA/ALPHA.TXT", Data: bytes.Repeat([]byte("Alpha nested text payload!\n"), 120)},
			{RelPath: "SUBA/RAND.BIN", Data: subRand},
			{RelPath: "SUBB/DEEP/SAME.TXT", Data: []byte("Deep nested file with duplicate basename.\n")},
			{RelPath: "SUBA/SAME.TXT", Data: []byte("Sibling nested file with same basename.\n")},
		},
	}

	return map[string]PayloadProfile{
		"empty":                 empty,
		"tiny":                  tiny,
		"ascii_text":            asciiText,
		"highly_compressible":   highlyComp,
		"binary_structured":     binStruct,
		"incompressible":        incomp,
		"multi_nested":          multiNested,
		"multi_nested_nonempty": multiNestedNonEmpty,
		"multi_nested_unique":   multiNestedUnique,
		"multi_flat":            multiFlat,
	}
}
