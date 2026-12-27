package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/internal/identify"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

type discardSink struct {
	files int
}

func (d *discardSink) WriteEntry(e format.Entry, r io.Reader) error {
	if e.IsDir || r == nil {
		return nil
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		return err
	}
	d.files++
	return nil
}

type uniextractDef struct {
	Name       string   `json:"name"`
	Extensions []string `json:"extensions"`
	Test       struct {
		Blob    string `json:"blob"`
		File    string `json:"file"`
		Content string `json:"content"`
	} `json:"test"`
}

func decodeGzipB64(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	return io.ReadAll(gr)
}

func runHarvest(corpusDir, uniDir string) error {
	cs, err := OpenCorpusStore(corpusDir)
	if err != nil {
		return err
	}

	addedUni, addedLocal, addedScratch := 0, 0, 0

	// 1. Harvest uniextract/defs/*.json embedded test blobs (authentic historical archives!)
	defsDir := filepath.Join(uniDir, "defs")
	if entries, err := os.ReadDir(defsDir); err == nil {
		for _, de := range entries {
			if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(defsDir, de.Name()))
			if err != nil {
				continue
			}
			var def uniextractDef
			if err := json.Unmarshal(raw, &def); err != nil || def.Test.Blob == "" {
				continue
			}
			blob, err := decodeGzipB64(def.Test.Blob)
			if err != nil || len(blob) == 0 {
				continue
			}
			extHint := "sample.bin"
			if len(def.Extensions) > 0 {
				extHint = "sample." + strings.TrimPrefix(def.Extensions[0], ".")
			}
			m, err := identify.Identify(bytes.NewReader(blob), int64(len(blob)), extHint, "")
			if err != nil {
				continue
			}
			switch m.Kind {
			case identify.KindNative:
				ok, err := cs.Add(blob, ManifestEntry{
					ExpectedKind:   "native",
					ExpectedFormat: m.ID,
					Source:         "harvest-uniextract",
					Variant:        strings.TrimSuffix(de.Name(), ".json"),
					OriginalName:   extHint,
					Headerless:     m.Format.Headerless(),
					MatchMode:      "wild",
				})
				if err == nil && ok {
					addedUni++
				}
			case identify.KindSystemPackage:
				ok, err := cs.Add(blob, ManifestEntry{
					ExpectedKind:   "system_package",
					ExpectedFormat: m.ID,
					Source:         "neg-system",
					Variant:        "uniextract-" + strings.TrimSuffix(de.Name(), ".json"),
					OriginalName:   extHint,
					MatchMode:      "negative",
				})
				if err == nil && ok {
					addedUni++
				}
			}
		}
	}

	// 2. Harvest sibling repo sample directories (goasd, goMAr, gosqueeze)
	repoParent := filepath.Clean(filepath.Join(".", ".."))
	sampleDirs := []string{
		filepath.Join(repoParent, "goasd", "samples"),
		filepath.Join(repoParent, "goMAr", "samples"),
		filepath.Join(repoParent, "gosqueeze", "samples"),
	}
	for _, dir := range sampleDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, de := range entries {
			if de.IsDir() || strings.EqualFold(de.Name(), "README.md") {
				continue
			}
			p := filepath.Join(dir, de.Name())
			data, err := os.ReadFile(p)
			if err != nil || len(data) == 0 || len(data) > 4<<20 {
				continue
			}
			m, err := identify.Identify(bytes.NewReader(data), int64(len(data)), de.Name(), "")
			if err != nil || m.Kind != identify.KindNative {
				continue
			}
			ok, err := cs.Add(data, ManifestEntry{
				ExpectedKind:   "native",
				ExpectedFormat: m.ID,
				Source:         "harvest-local",
				Variant:        de.Name(),
				OriginalName:   de.Name(),
				Headerless:     m.Format.Headerless(),
				MatchMode:      "wild",
			})
			if err == nil && ok {
				addedLocal++
			}
		}
	}

	// 3. Harvest clean verified authoring archives from scratch/re_* and scratch/wine_batch1
	scratchRoot := filepath.Dir(uniDir)
	scratchDirs := []string{"re_ain", "re_three", "re_five", "re_five2", "re_final13", "wine_batch1"}
	seenPerFmt := make(map[string]int)
	const maxPerFmtFromScratch = 15
	for _, sub := range scratchDirs {
		root := filepath.Join(scratchRoot, sub)
		if _, err := os.Stat(root); err != nil {
			continue
		}
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Size() == 0 || info.Size() > 2<<20 {
				return nil
			}
			// Skip executables, source files, docs, and zip containers of tools
			lowExt := strings.ToLower(filepath.Ext(d.Name()))
			switch lowExt {
			case ".exe", ".com", ".dll", ".bat", ".c", ".h", ".cpp", ".txt", ".doc", ".md", ".zip", ".go", ".py", ".ps1", ".log", ".asm", ".obj", ".map", ".ini", ".cfg":
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			m, err := identify.Identify(bytes.NewReader(data), int64(len(data)), "mystery.bin", "")
			if err != nil || m.Kind != identify.KindNative || m.Format.Headerless() {
				return nil
			}
			if seenPerFmt[m.ID] >= maxPerFmtFromScratch {
				return nil
			}
			// Verify it cleanly extracts at least 1 file (filters out broken RE probe files)
			sink := &discardSink{}
			subReader := bytes.NewReader(data[m.DataOffset:])
			if err := m.Format.Extract(subReader, int64(len(data))-m.DataOffset, sink, format.ExtractOptions{TestOnly: true}); err != nil || sink.files == 0 {
				return nil
			}
			ok, err := cs.Add(data, ManifestEntry{
				ExpectedKind:   "native",
				ExpectedFormat: m.ID,
				Source:         "harvest-scratch",
				Variant:        sub + "/" + d.Name(),
				OriginalName:   d.Name(),
				MatchMode:      "wild",
			})
			if err == nil && ok {
				seenPerFmt[m.ID]++
				addedScratch++
			}
			return nil
		})
	}

	if err := cs.Save(); err != nil {
		return err
	}
	fmt.Printf("Harvest complete: +%d uniextract defs, +%d sibling samples, +%d verified scratch archives (total corpus: %d)\n",
		addedUni, addedLocal, addedScratch, len(cs.Entries()))
	return nil
}

func runNegatives(corpusDir string) error {
	cs, err := OpenCorpusStore(corpusDir)
	if err != nil {
		return err
	}
	addedSys, addedNoise, addedAdv := 0, 0, 0

	// D1. Real common system packages (must classify as system_package, 0 false positives)
	{
		// Real ZIP (Store + Deflate)
		var zb bytes.Buffer
		zw := zip.NewWriter(&zb)
		w1, _ := zw.Create("hello.txt")
		_, _ = w1.Write([]byte("Hello real ZIP archive!\n"))
		w2, _ := zw.Create("sub/data.bin")
		_, _ = w2.Write(bytes.Repeat([]byte("ZIP_PAYLOAD_"), 200))
		_ = zw.Close()
		if ok, _ := cs.Add(zb.Bytes(), ManifestEntry{
			ExpectedKind: "system_package", ExpectedFormat: "zip", Source: "neg-system", Variant: "real-zip", MatchMode: "negative",
		}); ok {
			addedSys++
		}

		// Real GZIP
		var gb bytes.Buffer
		gw := gzip.NewWriter(&gb)
		_, _ = gw.Write(bytes.Repeat([]byte("Hello real GZIP stream!\n"), 100))
		_ = gw.Close()
		if ok, _ := cs.Add(gb.Bytes(), ManifestEntry{
			ExpectedKind: "system_package", ExpectedFormat: "gzip", Source: "neg-system", Variant: "real-gzip", MatchMode: "negative",
		}); ok {
			addedSys++
		}

		// Real TAR (ustar)
		var tb bytes.Buffer
		tw := tar.NewWriter(&tb)
		body := []byte("Hello real POSIX ustar TAR!\n")
		_ = tw.WriteHeader(&tar.Header{Name: "readme.txt", Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write(body)
		_ = tw.Close()
		if ok, _ := cs.Add(tb.Bytes(), ManifestEntry{
			ExpectedKind: "system_package", ExpectedFormat: "tar", Source: "neg-system", Variant: "real-tar", MatchMode: "negative",
		}); ok {
			addedSys++
		}

		// Standard system package signatures
		sysSamples := []struct {
			id   string
			data []byte
		}{
			{"bzip2", append([]byte("BZh91AY&SY"), bytes.Repeat([]byte{0x42}, 64)...)},
			{"xz", append([]byte{0xfd, '7', 'z', 'X', 'Z', 0x00, 0x00, 0x04}, make([]byte, 48)...)},
			{"7z", append([]byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04}, make([]byte, 48)...)},
			{"rar", append([]byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00}, make([]byte, 48)...)},
			{"zstd", append([]byte{0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0x00, 0x00}, make([]byte, 48)...)},
			{"lz4", append([]byte{0x04, 0x22, 0x4d, 0x18, 0x64, 0x40, 0xa7}, make([]byte, 48)...)},
			{"cab", append([]byte("MSCF\x00\x00\x00\x00"), make([]byte, 48)...)},
			{"ar", []byte("!<arch>\nhello.txt/      1700000000  0     0     100644  6         `\nhello\n")},
			{"cpio", []byte("07070100000001000081A40000000000000000000000016500000000000000000000000000000000000000000000000000000B00000000TRAILER!!!\x00\x00")},
			{"rpm", append([]byte{0xed, 0xab, 0xee, 0xdb, 0x03, 0x00}, make([]byte, 90)...)},
			{"arj", append([]byte{0x60, 0xea, 0x28, 0x00, 0x1e, 0x06, 0x01, 0x00}, make([]byte, 48)...)},
			{"lzip", append([]byte("LZIP\x01\x0c"), make([]byte, 48)...)},
			{"lzop", append([]byte{0x89, 'L', 'Z', 'O', 0x00, 0x0d, 0x0a, 0x1a, 0x0a}, make([]byte, 48)...)},
			{"compress", append([]byte{0x1f, 0x9d, 0x90, 0x48, 0x65, 0x6c}, make([]byte, 32)...)},
			{"lrzip", append([]byte("LRZI\x00\x06"), make([]byte, 48)...)},
			{"rzip", append([]byte("RZIP\x02\x01"), make([]byte, 48)...)},
			{"zpaq", append([]byte("7kSt\xa0\x31\x83\xd3\x8c\xb2\x28\xb0\xd3"), make([]byte, 48)...)},
		}
		for _, s := range sysSamples {
			if ok, _ := cs.Add(s.data, ManifestEntry{
				ExpectedKind: "system_package", ExpectedFormat: s.id, Source: "neg-system", Variant: "sig-" + s.id, MatchMode: "negative",
			}); ok {
				addedSys++
			}
		}
	}

	// D2. Non-archive noise (must NOT match any native format!)
	noiseSamples := []struct {
		name string
		data []byte
	}{
		{"empty-0b", []byte{}},
		{"1byte-zero", []byte{0x00}},
		{"1byte-ff", []byte{0xff}},
		{"plain-english", []byte("Hello world! This is an ordinary plain-text document with multiple lines.\nNothing archived here.\n")},
		{"json-doc", []byte(`{"name":"goExtract","version":"0.4.0","formats":104,"ok":true}` + "\n")},
		{"xml-doc", []byte(`<?xml version="1.0" encoding="UTF-8"?><root><item id="1">test</item></root>` + "\n")},
		{"html-doc", []byte("<!DOCTYPE html><html><head><title>Test</title></head><body><h1>Hello</h1></body></html>\n")},
		{"go-source", []byte("package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"hello\") }\n")},
		{"markdown", []byte("# Heading\n\n- Bullet 1\n- Bullet 2\n\n```go\nvar x = 1\n```\n")},
		{"csv-data", []byte("id,name,score\n1,alice,99.5\n2,bob,87.2\n3,carol,91.0\n")},
		{"png-hdr", append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 'I', 'H', 'D', 'R'}, make([]byte, 48)...)},
		{"jpeg-hdr", append([]byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01}, make([]byte, 64)...)},
		{"gif89a", append([]byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"), 0x00)},
		{"pdf-doc", []byte("%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\ntrailer << >>\n%%EOF\n")},
		{"sqlite3", append([]byte("SQLite format 3\x00\x10\x00\x01\x01\x00\x40\x20\x20"), make([]byte, 128)...)},
		{"elf64", append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, make([]byte, 120)...)},
		{"dos-mz-plain", buildPlainMZ()},
		{"zeros-64", make([]byte, 64)},
		{"zeros-4k", make([]byte, 4096)},
		{"zeros-32k", make([]byte, 32768)},
		{"ones-4k", bytes.Repeat([]byte{0xff}, 4096)},
		{"ascii-seq-4k", bytes.Repeat([]byte("0123456789abcdef"), 256)},
	}
	for _, ns := range noiseSamples {
		if ok, _ := cs.Add(ns.data, ManifestEntry{
			ExpectedKind: "unknown", Source: "neg-noise", Variant: ns.name, MatchMode: "negative",
		}); ok {
			addedNoise++
		}
	}
	rng := rand.New(rand.NewSource(991177))
	sizes := []int{2, 3, 4, 7, 12, 16, 24, 31, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536}
	for i, sz := range sizes {
		buf := make([]byte, sz)
		rng.Read(buf)
		if ok, _ := cs.Add(buf, ManifestEntry{
			ExpectedKind: "unknown", Source: "neg-noise", Variant: fmt.Sprintf("rand-%02d-%dB", i, sz), MatchMode: "negative",
		}); ok {
			addedNoise++
		}
	}

	// D3. Adversarial Zip-Slip probes (must NEVER write outside DestDir!)
	zipSlipNames := []string{
		"../../escaped_gauntlet.txt",
		"../../../escaped_deep.txt",
		"/etc/escaped_abs.txt",
		`..\..\escaped_win.txt`,
		`sub\..\..\..\escaped_mixed.txt`,
	}
	for i, badName := range zipSlipNames {
		// Craft HRX archive with traversal path
		hrx := []byte(fmt.Sprintf("<===> %s\nevil payload\n", badName))
		if ok, _ := cs.Add(hrx, ManifestEntry{
			ExpectedKind: "corrupt", ExpectedFormat: "hrx", Source: "neg-zipslip", Variant: fmt.Sprintf("hrx-%d", i), MatchMode: "negative",
		}); ok {
			addedAdv++
		}
		// Craft EA BIG archive with traversal path
		big := buildSingleBIG(badName, []byte("evil big payload"))
		if ok, _ := cs.Add(big, ManifestEntry{
			ExpectedKind: "corrupt", ExpectedFormat: "big", Source: "neg-zipslip", Variant: fmt.Sprintf("big-%d", i), MatchMode: "negative",
		}); ok {
			addedAdv++
		}
		// Craft Mozilla MAR with traversal path
		mar := buildSingleMozMAR(badName, []byte("evil mar payload"))
		if ok, _ := cs.Add(mar, ManifestEntry{
			ExpectedKind: "corrupt", ExpectedFormat: "mozmar", Source: "neg-zipslip", Variant: fmt.Sprintf("mozmar-%d", i), MatchMode: "negative",
		}); ok {
			addedAdv++
		}
		// Craft Dzip with traversal path
		dz := buildSingleDzipStore(badName, []byte("evil dzip payload"))
		if ok, _ := cs.Add(dz, ManifestEntry{
			ExpectedKind: "corrupt", ExpectedFormat: "dzip", Source: "neg-zipslip", Variant: fmt.Sprintf("dzip-%d", i), MatchMode: "negative",
		}); ok {
			addedAdv++
		}
	}

	// D4. Decompression bomb / oversized header probes (must reject safely without OOM!)
	bombs := []struct {
		fmtID string
		name  string
		data  []byte
	}{
		// Unix pack declaring 3.5 GiB uncompressed size
		{"pack", "pack-3.5gib", []byte{0x1f, 0x1e, 0xe0, 0x00, 0x00, 0x00, 1, 0, 'A', 0x00}},
		// MSCompress SZDD declaring 2 GiB uncompressed size
		{"mscompress", "szdd-2gib", []byte{0x53, 0x5a, 0x44, 0x44, 0x88, 0xf0, 0x27, 0x33, 'A', 'T', 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00}},
		// EDILZSS2 declaring 3 GiB uncompressed size
		{"edipack", "edi-3gib", append(append([]byte("EDILZSS2BOMB.BIN\x00\x00\x00\x00\x00"), 0x00, 0x00, 0x00, 0xc0), 0x00, 0x00, 0x00)},
		// WAD declaring 100M lumps
		{"wad", "wad-huge-lumps", []byte{'I', 'W', 'A', 'D', 0x00, 0xe1, 0xf5, 0x05, 0x0c, 0x00, 0x00, 0x00}},
		// GRP declaring 100M files
		{"grp", "grp-huge-files", append([]byte("KenSilverman"), 0x00, 0xe1, 0xf5, 0x05)},
		// BIG declaring 100M files
		{"big", "big-huge-files", []byte{'B', 'I', 'G', 'F', 0x20, 0, 0, 0, 0x05, 0xf5, 0xe1, 0x00, 0, 0, 0, 0x10}},
	}
	for _, b := range bombs {
		if ok, _ := cs.Add(b.data, ManifestEntry{
			ExpectedKind: "corrupt", ExpectedFormat: b.fmtID, Source: "neg-bomb", Variant: b.name, MatchMode: "negative",
		}); ok {
			addedAdv++
		}
	}

	// D5. Truncated & bit-flipped mutations of existing native corpus archives
	existing := append([]ManifestEntry(nil), cs.Entries()...)
	corruptCount := 0
	for _, e := range existing {
		if e.ExpectedKind != "native" || corruptCount >= 60 {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(cs.Root, filepath.FromSlash(e.BlobPath)))
		if err != nil || len(raw) < 20 {
			continue
		}
		// 50% truncation
		trunc := raw[:len(raw)/2]
		if ok, _ := cs.Add(trunc, ManifestEntry{
			ExpectedKind: "corrupt", ExpectedFormat: e.ExpectedFormat, Source: "neg-corrupt", Variant: "trunc50-" + e.ExpectedFormat, MatchMode: "negative",
		}); ok {
			addedAdv++
			corruptCount++
		}
		// Random mid-body bit-flip
		mut := append([]byte(nil), raw...)
		for k := 0; k < 4; k++ {
			pos := len(mut)/3 + rng.Intn(len(mut)-len(mut)/3)
			mut[pos] ^= byte(1 << uint(rng.Intn(8)))
		}
		if ok, _ := cs.Add(mut, ManifestEntry{
			ExpectedKind: "corrupt", ExpectedFormat: e.ExpectedFormat, Source: "neg-corrupt", Variant: "bitflip-" + e.ExpectedFormat, MatchMode: "negative",
		}); ok {
			addedAdv++
			corruptCount++
		}
	}

	if err := cs.Save(); err != nil {
		return err
	}
	fmt.Printf("Negatives complete: +%d system packages, +%d noise files, +%d adversarial/corrupt (total corpus: %d)\n",
		addedSys, addedNoise, addedAdv, len(cs.Entries()))
	return nil
}

func buildPlainMZ() []byte {
	buf := make([]byte, 512)
	buf[0], buf[1] = 'M', 'Z'
	binary.LittleEndian.PutUint16(buf[2:4], 0)
	binary.LittleEndian.PutUint16(buf[4:6], 1) // 1 page = 512 bytes, no overlay
	binary.LittleEndian.PutUint16(buf[8:10], 2)
	return buf
}

func buildSingleBIG(name string, payload []byte) []byte {
	dataStart := uint32(16 + 8 + len(name) + 1)
	total := dataStart + uint32(len(payload))
	var b bytes.Buffer
	b.WriteString("BIGF")
	_ = binary.Write(&b, binary.LittleEndian, total)
	_ = binary.Write(&b, binary.BigEndian, uint32(1))
	_ = binary.Write(&b, binary.BigEndian, dataStart)
	_ = binary.Write(&b, binary.BigEndian, dataStart)
	_ = binary.Write(&b, binary.BigEndian, uint32(len(payload)))
	b.WriteString(name)
	b.WriteByte(0)
	b.Write(payload)
	return b.Bytes()
}

func buildSingleMozMAR(name string, payload []byte) []byte {
	var arc bytes.Buffer
	arc.WriteString("MAR1")
	arc.Write(make([]byte, 16))
	off := uint32(arc.Len())
	arc.Write(payload)
	idxOff := uint32(arc.Len())
	var idx bytes.Buffer
	_ = binary.Write(&idx, binary.BigEndian, off)
	_ = binary.Write(&idx, binary.BigEndian, uint32(len(payload)))
	_ = binary.Write(&idx, binary.BigEndian, uint32(0o644))
	idx.WriteString(name)
	idx.WriteByte(0)
	_ = binary.Write(&arc, binary.BigEndian, uint32(idx.Len()))
	arc.Write(idx.Bytes())
	raw := arc.Bytes()
	binary.BigEndian.PutUint32(raw[4:8], idxOff)
	binary.BigEndian.PutUint64(raw[8:16], uint64(len(raw)))
	return raw
}

func buildSingleDzipStore(name string, payload []byte) []byte {
	var b bytes.Buffer
	b.Write([]byte{'D', 'Z', 3, 2})
	dirOff := uint32(12 + len(payload))
	_ = binary.Write(&b, binary.LittleEndian, dirOff)
	_ = binary.Write(&b, binary.LittleEndian, uint32(1))
	b.Write(payload)
	nameBytes := append([]byte(name), 0)
	var rec [32]byte
	binary.LittleEndian.PutUint32(rec[0:4], 12)
	binary.LittleEndian.PutUint32(rec[4:8], uint32(len(payload)))
	binary.LittleEndian.PutUint32(rec[8:12], uint32(len(payload)))
	binary.LittleEndian.PutUint16(rec[12:14], uint16(len(nameBytes)))
	binary.LittleEndian.PutUint32(rec[16:20], archiveutil.CRC32Uninverted(payload))
	binary.LittleEndian.PutUint32(rec[20:24], 8) // TYPE_STORE
	binary.LittleEndian.PutUint32(rec[28:32], uint32(len(payload)))
	b.Write(rec[:])
	b.Write(nameBytes)
	return b.Bytes()
}
