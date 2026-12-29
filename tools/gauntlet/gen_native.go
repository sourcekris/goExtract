package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
)

func runGenNative(corpusDir string) error {
	cs, err := OpenCorpusStore(corpusDir)
	if err != nil {
		return err
	}
	profiles := BuildPayloadProfiles()
	added := 0

	addEntry := func(fmtID, variant, profile, matchMode string, data []byte, files []PayloadFile) {
		exp := make(map[string]ExpectedFile, len(files))
		for _, f := range files {
			exp[f.RelPath] = ExpectedFile{Size: int64(len(f.Data)), SHA256: sha256Hex(f.Data)}
		}
		ok, err := cs.Add(data, ManifestEntry{
			ExpectedKind:   "native",
			ExpectedFormat: fmtID,
			Source:         "gen-native",
			Variant:        variant,
			PayloadProfile: profile,
			MatchMode:      matchMode,
			ExpectedFiles:  exp,
		})
		if err == nil && ok {
			added++
		}
	}

	singleProfiles := []string{"empty", "tiny", "ascii_text", "highly_compressible", "binary_structured", "incompressible"}
	multiProfiles := []string{"tiny", "ascii_text", "highly_compressible", "binary_structured", "incompressible", "multi_flat", "multi_nested"}
	flatMultiProfiles := []string{"tiny", "ascii_text", "highly_compressible", "binary_structured", "incompressible", "multi_flat"}

	// 1. WAD (IWAD & PWAD)
	for _, pname := range flatMultiProfiles {
		p := profiles[pname]
		for _, sig := range []string{"IWAD", "PWAD"} {
			wadBytes, expFiles := genWAD(sig, p.Files)
			addEntry("wad", sig, pname, "exact", wadBytes, expFiles)
		}
	}

	// 1b. Unix AR (SysV/GNU + BSD long names)
	for _, pname := range flatMultiProfiles {
		p := profiles[pname]
		var buf bytes.Buffer
		buf.WriteString("!<arch>\n")
		for _, f := range p.Files {
			name := filepath.Base(f.RelPath) + "/"
			fmt.Fprintf(&buf, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", name, 1700000000, 0, 0, 0o100644, len(f.Data))
			buf.Write(f.Data)
			if len(f.Data)%2 == 1 {
				buf.WriteByte('\n')
			}
		}
		addEntry("ar", "sysv-gnu", pname, "basename", buf.Bytes(), p.Files)
	}

	// 2. GRP (Build Engine)
	for _, pname := range flatMultiProfiles {
		p := profiles[pname]
		grpBytes, expFiles := genGRP(p.Files)
		addEntry("grp", "standard", pname, "exact", grpBytes, expFiles)
	}

	// 3. EA BIG (BIGF, BIG4, BIG2)
	for _, pname := range multiProfiles {
		p := profiles[pname]
		for _, sig := range []string{"BIGF", "BIG4", "BIG2"} {
			bigBytes := genBIG(sig, p.Files)
			addEntry("big", sig, pname, "exact", bigBytes, p.Files)
		}
	}

	// 4. HRX (Human Readable Archive) — text payloads & multi_nested text
	for _, pname := range []string{"empty", "tiny", "ascii_text"} {
		p := profiles[pname]
		hrxBytes := genHRX(5, p.Files)
		addEntry("hrx", "eq5", pname, "exact", hrxBytes, p.Files)
	}
	{
		hrxFiles := []PayloadFile{
			{RelPath: "README.md", Data: []byte("# HRX Test\nLine 2\n")},
			{RelPath: "sub/a.txt", Data: []byte("Nested file A\n")},
			{RelPath: "sub/deep/b.txt", Data: []byte("Nested file B with <===> in body\n")},
		}
		addEntry("hrx", "eq7-nested", "custom_nested", "exact", genHRX(7, hrxFiles), hrxFiles)
	}

	// 5. XP3 (KiriKiri: raw index + zlib index, Store + Zlib segments)
	for _, pname := range multiProfiles {
		p := profiles[pname]
		addEntry("xp3", "raw-idx-store", pname, "exact", genXP3(p.Files, false, false), p.Files)
		addEntry("xp3", "zlib-idx-zlib", pname, "exact", genXP3(p.Files, true, true), p.Files)
	}

	// 6. RARC (GameCube/Wii directory tree)
	for _, pname := range multiProfiles {
		p := profiles[pname]
		addEntry("rarc", "tree", pname, "exact", genRARC(p.Files), p.Files)
	}

	// 7. Mozilla MAR (MAR1)
	for _, pname := range multiProfiles {
		p := profiles[pname]
		addEntry("mozmar", "mar1", pname, "exact", genMozMAR(p.Files), p.Files)
	}

	// 8. Quake PAK
	for _, pname := range multiProfiles {
		p := profiles[pname]
		addEntry("pak", "quake", pname, "exact", genPAK(p.Files), p.Files)
	}

	// 9. Maxis FAR (v1A, v1B, v3)
	for _, pname := range multiProfiles {
		p := profiles[pname]
		addEntry("far", "v1A", pname, "exact", genFAR(1, false, p.Files), p.Files)
		addEntry("far", "v1B", pname, "exact", genFAR(1, true, p.Files), p.Files)
		addEntry("far", "v3", pname, "exact", genFAR(3, false, p.Files), p.Files)
	}

	// 10. AppleSingle & AppleDouble (v1 & v2)
	for _, pname := range singleProfiles {
		p := profiles[pname]
		f := p.Files[0]
		addEntry("applesingle", "v2", pname, "exact", genAppleSD(0x00051600, 0x00020000, f.RelPath, f.Data), p.Files)
		if len(f.Data) > 0 {
			addEntry("appledouble", "v2", pname, "wild", genAppleSD(0x00051607, 0x00020000, f.RelPath, f.Data), nil)
		}
	}

	// 11. Classic Mac: PackIt, Compact Pro, StuffIt, MacBinary, BinHex
	for _, pname := range singleProfiles {
		p := profiles[pname]
		f := p.Files[0]
		addEntry("packit", "PMag-store", pname, "exact", genPackItStore(f.RelPath, f.Data), p.Files)
		addEntry("cpt", "store", pname, "exact", genCPTStore(f.RelPath, f.Data), p.Files)
		addEntry("stuffit", "SIT-store", pname, "exact", genStuffItStore(f.RelPath, f.Data), p.Files)
		addEntry("macbinary", "II", pname, "exact", genMacBinary(f.RelPath, f.Data), p.Files)
		addEntry("binhex", "4.0", pname, "exact", genBinHex(f.RelPath, f.Data), p.Files)
	}
	// Nested Classic Mac folders: Compact Pro & StuffIt
	{
		p := profiles["multi_nested"]
		addEntry("cpt", "store-nested", "multi_nested", "exact", genCPTNestedStore(p.Files), p.Files)
		addEntry("stuffit", "SIT-store-nested", "multi_nested", "exact", genStuffItNestedStore(p.Files), p.Files)
	}

	// 12. Apple II: NuFX (Store) & Binary II (single + multi + nested)
	for _, pname := range multiProfiles {
		p := profiles[pname]
		addEntry("nufx", "store", pname, "exact", genNuFXStore(p.Files), p.Files)
		addEntry("binary2", "chained", pname, "exact", genBinary2(p.Files), p.Files)
	}

	// 13. Commodore 64: Lynx & C64ARC
	for _, pname := range []string{"tiny", "ascii_text", "incompressible"} {
		p := profiles[pname]
		f := p.Files[0]
		short := strings.ToUpper(strings.TrimSuffix(f.RelPath, filepath.Ext(f.RelPath)))
		if len(short) > 12 {
			short = short[:12]
		}
		expFile := []PayloadFile{{RelPath: short, Data: f.Data}}
		addEntry("lynx", "prg", pname, "basename", genLynx(short, f.Data), expFile)
		addEntry("c64arc", "v2-store", pname, "basename", genC64ARC(short, f.Data), expFile)
	}

	// 14. Acorn RISC OS: ArcFS & Spark (flat + nested subdirs)
	for _, pname := range flatMultiProfiles {
		p := profiles[pname]
		exp := renameFlatMax10(p.Files)
		addEntry("arcfs", "store", pname, "exact", genArcFSStore(exp), exp)
		addEntry("spark", "store", pname, "exact", genSparkStore(exp), exp)
	}
	{
		p := profiles["multi_nested"]
		addEntry("arcfs", "store-nested", "multi_nested", "exact", genArcFSNestedStore(p.Files), p.Files)
		addEntry("spark", "store-nested", "multi_nested", "exact", genSparkNestedStore(p.Files), p.Files)
	}

	// 15. Dzip (Store & Zlib, nested)
	for _, pname := range multiProfiles {
		p := profiles[pname]
		addEntry("dzip", "v3.2-zlib", pname, "exact", genDzip(p.Files, true), p.Files)
		addEntry("dzip", "v3.2-store", pname, "exact", genDzip(p.Files, false), p.Files)
	}

	// 16. Unix pack (.z) — left-aligned canonical Huffman
	for _, pname := range []string{"empty", "tiny", "ascii_text", "highly_compressible"} {
		p := profiles[pname]
		f := p.Files[0]
		if data, ok := genUnixPack(f.Data); ok {
			addEntry("pack", "canonical", pname, "single_content", data, p.Files)
		}
	}

	// 17. MS Compress (SZDD A/B, SZ, KWAJ Store/XOR/LZSS18/MSZIP)
	for _, pname := range singleProfiles {
		p := profiles[pname]
		f := p.Files[0]
		addEntry("mscompress", "szdd-A", pname, "single_content", genSZDD(f.Data, 'A', 'T'), p.Files)
		addEntry("mscompress", "szdd-B", pname, "single_content", genSZDD(f.Data, 'B', 'T'), p.Files)
		addEntry("mscompress", "sz", pname, "single_content", genSZ(f.Data), p.Files)
		base := strings.TrimSuffix(f.RelPath, filepath.Ext(f.RelPath))
		ext := strings.TrimPrefix(filepath.Ext(f.RelPath), ".")
		addEntry("mscompress", "kwaj-store", pname, "basename", genKWAJ(0, base, ext, f.Data, f.Data), p.Files)
		xored := make([]byte, len(f.Data))
		for i, b := range f.Data {
			xored[i] = b ^ 0xff
		}
		addEntry("mscompress", "kwaj-xor", pname, "basename", genKWAJ(1, base, ext, f.Data, xored), p.Files)
		addEntry("mscompress", "kwaj-lzss18", pname, "basename", genKWAJ(2, base, ext, f.Data, encodeLZSSLit(f.Data)), p.Files)
		if len(f.Data) <= 32768 {
			addEntry("mscompress", "kwaj-mszip", pname, "basename", genKWAJ(4, base, ext, f.Data, encodeMSZIP(f.Data)), p.Files)
		}
	}

	// 18. Freeze (v1 & v2)
	for _, pname := range []string{"empty", "tiny", "ascii_text", "incompressible"} {
		p := profiles[pname]
		f := p.Files[0]
		if len(f.Data) <= 16384 {
			addEntry("freeze", "v2", pname, "single_content", genFreezeV2(f.Data), p.Files)
			if len(f.Data) > 0 {
				addEntry("freeze", "v1", pname, "single_content", genFreezeV1(f.Data), p.Files)
			}
		}
	}

	// 19. EDI Pack (EDILZSS1, EDILZSS2, LZSSLib)
	for _, pname := range singleProfiles {
		p := profiles[pname]
		f := p.Files[0]
		addEntry("edipack", "EDILZSS2", pname, "basename", genEDIPack2(f.RelPath, f.Data), p.Files)
		addEntry("edipack", "EDILZSS1", pname, "basename", genEDIPack1(f.RelPath, f.Data), p.Files)
	}

	// 20. DCL-based DOS installers: QIP (v1 & v2), PC-Shrink (v1 & v2), ZPK2, ISZ
	dclSample := []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}
	dclWant := []byte("AIAIAIAIAIAIA")
	for _, cnt := range []int{1, 3, 5} {
		var files []PayloadFile
		for i := 0; i < cnt; i++ {
			files = append(files, PayloadFile{RelPath: fmt.Sprintf("F%d.TXT", i), Data: dclWant})
		}
		addEntry("qip", fmt.Sprintf("v2-%df", cnt), "dcl", "exact", genQIPv2(files, dclSample), files)
		addEntry("qip", fmt.Sprintf("v1-%df", cnt), "dcl", "exact", genQIPv1(files, dclSample), files)
		addEntry("pcshrink", fmt.Sprintf("v2-%df", cnt), "dcl", "exact", genPCShrinkV2(files, dclSample), files)
		addEntry("pcshrink", fmt.Sprintf("v1-%df", cnt), "dcl", "exact", genPCShrinkV1(files, dclSample), files)
		addEntry("zpk2", fmt.Sprintf("%df", cnt), "dcl", "exact", genZPK2(files, dclSample), files)
		addEntry("isz", fmt.Sprintf("%df", cnt), "dcl", "exact", genISZ(files, dclSample), files)
	}
	{
		dclNested := []PayloadFile{
			{RelPath: "README.TXT", Data: dclWant},
			{RelPath: "SUBA/ALPHA.TXT", Data: dclWant},
			{RelPath: "SUBA/SAME.TXT", Data: dclWant},
			{RelPath: "SUBB/DEEP/SAME.TXT", Data: dclWant},
		}
		addEntry("pcshrink", "v2-nested", "dcl_nested", "exact", genPCShrinkV2(dclNested, dclSample), dclNested)
		addEntry("isz", "nested", "dcl_nested", "exact", genISZNested(dclNested, dclSample), dclNested)
		addEntry("cmz", "dcl-nested", "dcl_nested", "exact", genCMZNestedDCL(dclNested, dclSample), dclNested)
	}

	// 21. DIET (v1.44 & v1.02)
	for _, pname := range []string{"empty", "tiny", "ascii_text", "incompressible"} {
		p := profiles[pname]
		f := p.Files[0]
		addEntry("diet", "data-v1.44", pname, "single_content", genDIET(f.Data, true), p.Files)
		addEntry("diet", "data-v1.02", pname, "single_content", genDIET(f.Data, false), p.Files)
	}

	// 22. OS/2 PACK (IBM 12-bit LZW: FE FF multi-file + FF FF single-file)
	for _, pname := range []string{"tiny", "ascii_text", "highly_compressible", "multi_flat", "multi_nested"} {
		p := profiles[pname]
		addEntry("os2pack", "0xfffe", pname, "exact", genOS2PackFFFE(p.Files), p.Files)
	}
	for _, pname := range []string{"tiny", "ascii_text"} {
		p := profiles[pname]
		f := p.Files[0]
		addEntry("os2pack", "0xffff", pname, "basename", genOS2PackFFFF(f.RelPath, f.Data), p.Files)
	}

	// 23. UUencode & XXencode
	for _, pname := range []string{"tiny", "ascii_text", "incompressible"} {
		p := profiles[pname]
		f := p.Files[0]
		addEntry("uue", "standard", pname, "basename", genUUE(f.RelPath, f.Data), p.Files)
		addEntry("xxe", "standard", pname, "basename", genXXE(f.RelPath, f.Data), p.Files)
	}

	// 24. CP/M LBR
	for _, pname := range flatMultiProfiles {
		p := profiles[pname]
		addEntry("lbr", "ludef5", pname, "basename", genLBR(p.Files), p.Files)
	}

	// 25. ACE v2 Store + MZ SFX overlay!
	for _, pname := range multiProfiles {
		p := profiles[pname]
		aceBytes := genACEStore(p.Files)
		addEntry("ace", "v2-store", pname, "exact", aceBytes, p.Files)
		if pname == "ascii_text" || pname == "multi_nested" {
			sfx := append(buildPlainMZ(), aceBytes...)
			addEntry("ace", "v2-store-sfx", pname, "exact", sfx, p.Files)
		}
	}

	// 26. ALZ (Store & Deflate) & EGG (Store & Deflate)
	for _, pname := range multiProfiles {
		p := profiles[pname]
		addEntry("alz", "deflate", pname, "exact", genALZ(p.Files, true), p.Files)
		addEntry("alz", "store", pname, "exact", genALZ(p.Files, false), p.Files)
		addEntry("egg", "deflate", pname, "exact", genEGG(p.Files, true), p.Files)
		addEntry("egg", "store", pname, "exact", genEGG(p.Files, false), p.Files)
	}

	// 27. Remaining subdirectory-capable formats (synthetic nested archives for 100% subdir coverage)
	{
		p := profiles["multi_nested"]
		addEntry("arx", "store-nested", "multi_nested", "exact", genARXNestedStore(p.Files), p.Files)
		addEntry("asd", "v1-lzss-nested", "multi_nested", "exact", genASDV1Nested(p.Files), p.Files)
		addEntry("cru", "store-nested", "multi_nested", "exact", genCRUNested(p.Files), p.Files)
		addEntry("lzx", "store-nested", "multi_nested", "exact", genLZXNestedStore(p.Files), p.Files)
		addEntry("mar", "store-nested", "multi_nested", "exact", genMARNestedStore(p.Files), p.Files)
		addEntry("paq", "store-nested", "multi_nested", "exact", genPAQNestedStore(p.Files), p.Files)
		addEntry("pma", "pm0-l1-nested", "multi_nested", "exact", genPMANestedStore(p.Files), p.Files)
		addEntry("zoo", "t2-store-nested", "multi_nested", "exact", genZOONestedStore(p.Files), p.Files)
		kgbBytes, kgbFiles := genKGBNested()
		addEntry("kgb", "paq6-l0-nested", "kgb_nested", "exact", kgbBytes, kgbFiles)
	}

	// 28. Tier 1 ArchiveTeam formats (bar, aombar, xar, bga, nar, siva, qfc, hmm, tpac, c64lbr, warc)
	for _, pname := range multiProfiles {
		p := profiles[pname]
		addEntry("bar", "sunos-store", pname, "exact", genSunBar(p.Files), p.Files)
		addEntry("aombar", "v6-store", pname, "exact", genAomBar(p.Files, false), p.Files)
		addEntry("aombar", "v6-l33t", pname, "exact", genAomBar(p.Files, true), p.Files)
		addEntry("xar", "v1-zlib", pname, "exact", genXAR(p.Files), p.Files)
		addEntry("bga", "gza-gzip", pname, "exact", genBGA(p.Files), p.Files)
		addEntry("nar", "nix-v1", pname, "exact", genNAR(p.Files), p.Files)
		addEntry("siva", "v1-multiblock", pname, "exact", genSiva(p.Files), p.Files)
		addEntry("qfc", "v2-classic", pname, "exact", genQFC(p.Files, false), p.Files)
		addEntry("qfc", "v3-extended", pname, "exact", genQFC(p.Files, true), p.Files)
		addEntry("hmm", "packfile", pname, "exact", genHMM(p.Files), p.Files)
	}
	for _, pname := range flatMultiProfiles {
		p := profiles[pname]
		tpacBytes, tpacExp := genTPAC(p.Files)
		addEntry("tpac", "v1.7", pname, "exact", tpacBytes, tpacExp)
		c64Bytes, c64Exp := genC64LBR(p.Files)
		addEntry("c64lbr", "dwb", pname, "exact", c64Bytes, c64Exp)
	}
	for _, pname := range []string{"tiny", "ascii_text", "multi_flat"} {
		p := profiles[pname]
		warcBytes, warcExp := genWARC(p.Files)
		addEntry("warc", "warc-1.0", pname, "exact", warcBytes, warcExp)
	}

	if err := cs.Save(); err != nil {
		return err
	}
	fmt.Printf("gen-native complete: +%d ground-truth archives (total corpus: %d)\n", added, len(cs.Entries()))
	return nil
}

// --- Format encoders below ---

func genWAD(sig string, files []PayloadFile) ([]byte, []PayloadFile) {
	var body bytes.Buffer
	body.WriteString(sig)
	_ = binary.Write(&body, binary.LittleEndian, uint32(len(files)))
	_ = binary.Write(&body, binary.LittleEndian, uint32(0)) // dirOff placeholder
	var dir bytes.Buffer
	var exp []PayloadFile
	for i, f := range files {
		lump := strings.ToUpper(strings.TrimSuffix(filepath.Base(f.RelPath), filepath.Ext(f.RelPath)))
		if len(lump) > 8 {
			lump = lump[:8]
		}
		if lump == "" {
			lump = fmt.Sprintf("LUMP%d", i)
		}
		off := uint32(body.Len())
		body.Write(f.Data)
		_ = binary.Write(&dir, binary.LittleEndian, off)
		_ = binary.Write(&dir, binary.LittleEndian, uint32(len(f.Data)))
		var name8 [8]byte
		copy(name8[:], lump)
		dir.Write(name8[:])
		exp = append(exp, PayloadFile{RelPath: lump, Data: f.Data})
	}
	dirOff := uint32(body.Len())
	body.Write(dir.Bytes())
	raw := body.Bytes()
	binary.LittleEndian.PutUint32(raw[8:12], dirOff)
	return raw, exp
}

func genGRP(files []PayloadFile) ([]byte, []PayloadFile) {
	var out bytes.Buffer
	out.WriteString("KenSilverman")
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(files)))
	var exp []PayloadFile
	for _, f := range files {
		base := strings.ToUpper(filepath.Base(f.RelPath))
		if len(base) > 12 {
			base = base[:12]
		}
		var name12 [12]byte
		copy(name12[:], base)
		out.Write(name12[:])
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(f.Data)))
		exp = append(exp, PayloadFile{RelPath: base, Data: f.Data})
	}
	for _, f := range files {
		out.Write(f.Data)
	}
	return out.Bytes(), exp
}

func genBIG(sig string, files []PayloadFile) []byte {
	indexLen := 0
	for _, f := range files {
		indexLen += 8 + len(f.RelPath) + 1
	}
	dataStart := uint32(16 + indexLen)
	totalData := uint32(0)
	for _, f := range files {
		totalData += uint32(len(f.Data))
	}
	var out bytes.Buffer
	out.WriteString(sig)
	_ = binary.Write(&out, binary.LittleEndian, dataStart+totalData)
	_ = binary.Write(&out, binary.BigEndian, uint32(len(files)))
	_ = binary.Write(&out, binary.BigEndian, dataStart)
	cur := dataStart
	for _, f := range files {
		_ = binary.Write(&out, binary.BigEndian, cur)
		_ = binary.Write(&out, binary.BigEndian, uint32(len(f.Data)))
		out.WriteString(strings.ReplaceAll(f.RelPath, "/", `\`))
		out.WriteByte(0)
		cur += uint32(len(f.Data))
	}
	for _, f := range files {
		out.Write(f.Data)
	}
	return out.Bytes()
}

func genHRX(eqCount int, files []PayloadFile) []byte {
	b := "<" + strings.Repeat("=", eqCount) + ">"
	var out bytes.Buffer
	fmt.Fprintf(&out, "%s\nGenerated HRX corpus test\n", b)
	for i, f := range files {
		if i > 0 {
			out.WriteByte('\n')
		}
		fmt.Fprintf(&out, "%s %s\n", b, f.RelPath)
		out.Write(f.Data)
	}
	return out.Bytes()
}

func genXP3(files []PayloadFile, compIdx, compSeg bool) []byte {
	wrap := func(tag string, body []byte) []byte {
		var b bytes.Buffer
		b.WriteString(tag)
		_ = binary.Write(&b, binary.LittleEndian, uint64(len(body)))
		b.Write(body)
		return b.Bytes()
	}
	zlibPack := func(d []byte) []byte {
		var b bytes.Buffer
		zw := zlib.NewWriter(&b)
		_, _ = zw.Write(d)
		_ = zw.Close()
		return b.Bytes()
	}
	var arc bytes.Buffer
	arc.Write([]byte{0x58, 0x50, 0x33, 0x0D, 0x0A, 0x20, 0x0A, 0x1A, 0x8B, 0x67, 0x01})
	arc.Write(make([]byte, 8))

	var rawIdx bytes.Buffer
	for _, f := range files {
		off := uint64(arc.Len())
		packed := f.Data
		flag := uint32(0)
		if compSeg {
			packed = zlibPack(f.Data)
			flag = 1
		}
		arc.Write(packed)

		var info bytes.Buffer
		_ = binary.Write(&info, binary.LittleEndian, uint32(0))
		_ = binary.Write(&info, binary.LittleEndian, uint64(len(f.Data)))
		_ = binary.Write(&info, binary.LittleEndian, uint64(len(packed)))
		u16 := utf16.Encode([]rune(f.RelPath))
		_ = binary.Write(&info, binary.LittleEndian, uint16(len(u16)))
		for _, c := range u16 {
			_ = binary.Write(&info, binary.LittleEndian, c)
		}
		var segm bytes.Buffer
		_ = binary.Write(&segm, binary.LittleEndian, flag)
		_ = binary.Write(&segm, binary.LittleEndian, off)
		_ = binary.Write(&segm, binary.LittleEndian, uint64(len(f.Data)))
		_ = binary.Write(&segm, binary.LittleEndian, uint64(len(packed)))

		var adlr [4]byte
		binary.LittleEndian.PutUint32(adlr[:], adler32.Checksum(f.Data))

		var sub bytes.Buffer
		sub.Write(wrap("info", info.Bytes()))
		sub.Write(wrap("segm", segm.Bytes()))
		sub.Write(wrap("adlr", adlr[:]))
		rawIdx.Write(wrap("File", sub.Bytes()))
	}

	idxOff := uint64(arc.Len())
	if compIdx {
		z := zlibPack(rawIdx.Bytes())
		arc.WriteByte(1)
		_ = binary.Write(&arc, binary.LittleEndian, uint64(len(z)))
		_ = binary.Write(&arc, binary.LittleEndian, uint64(rawIdx.Len()))
		arc.Write(z)
	} else {
		arc.WriteByte(0)
		_ = binary.Write(&arc, binary.LittleEndian, uint64(rawIdx.Len()))
		arc.Write(rawIdx.Bytes())
	}
	raw := arc.Bytes()
	binary.LittleEndian.PutUint64(raw[11:19], idxOff)
	return raw
}

func genRARC(files []PayloadFile) []byte {
	type dirNode struct {
		name    string
		parent  int
		subdirs map[string]int
		files   []PayloadFile
	}
	nodes := []*dirNode{{name: "root", parent: -1, subdirs: make(map[string]int)}}
	for _, f := range files {
		parts := strings.Split(f.RelPath, "/")
		cur := 0
		for _, d := range parts[:len(parts)-1] {
			next, ok := nodes[cur].subdirs[d]
			if !ok {
				next = len(nodes)
				nodes = append(nodes, &dirNode{name: d, parent: cur, subdirs: make(map[string]int)})
				nodes[cur].subdirs[d] = next
			}
			cur = next
		}
		nodes[cur].files = append(nodes[cur].files, PayloadFile{RelPath: parts[len(parts)-1], Data: f.Data})
	}

	var strTab bytes.Buffer
	addStr := func(s string) uint16 {
		off := uint16(strTab.Len())
		strTab.WriteString(s)
		strTab.WriteByte(0)
		return off
	}
	nodeNameOffs := make([]uint16, len(nodes))
	for i, n := range nodes {
		nodeNameOffs[i] = addStr(n.name)
	}

	var nodeBuf, fileBuf, dataBuf bytes.Buffer
	fileIdx := uint32(0)
	fileID := uint16(0)
	for i, n := range nodes {
		first := fileIdx
		cnt := uint16(0)
		for subName, subIdx := range n.subdirs {
			snOff := addStr(subName)
			_ = binary.Write(&fileBuf, binary.BigEndian, uint16(0xFFFF))
			_ = binary.Write(&fileBuf, binary.BigEndian, uint16(0))
			fileBuf.Write([]byte{0x02, 0})
			_ = binary.Write(&fileBuf, binary.BigEndian, snOff)
			_ = binary.Write(&fileBuf, binary.BigEndian, uint32(subIdx))
			_ = binary.Write(&fileBuf, binary.BigEndian, uint32(0x10))
			_ = binary.Write(&fileBuf, binary.BigEndian, uint32(0))
			fileIdx++
			cnt++
		}
		for _, f := range n.files {
			fnOff := addStr(f.RelPath)
			dOff := uint32(dataBuf.Len())
			dataBuf.Write(f.Data)
			_ = binary.Write(&fileBuf, binary.BigEndian, fileID)
			_ = binary.Write(&fileBuf, binary.BigEndian, uint16(0))
			fileBuf.Write([]byte{0x11, 0})
			_ = binary.Write(&fileBuf, binary.BigEndian, fnOff)
			_ = binary.Write(&fileBuf, binary.BigEndian, dOff)
			_ = binary.Write(&fileBuf, binary.BigEndian, uint32(len(f.Data)))
			_ = binary.Write(&fileBuf, binary.BigEndian, uint32(0))
			fileID++
			fileIdx++
			cnt++
		}
		tag := strings.ToUpper(n.name)
		for len(tag) < 4 {
			tag += " "
		}
		nodeBuf.WriteString(tag[:4])
		_ = binary.Write(&nodeBuf, binary.BigEndian, uint32(nodeNameOffs[i]))
		_ = binary.Write(&nodeBuf, binary.BigEndian, uint16(0))
		_ = binary.Write(&nodeBuf, binary.BigEndian, cnt)
		_ = binary.Write(&nodeBuf, binary.BigEndian, first)
	}

	nodesOffRel := uint32(0x20)
	filesOffRel := nodesOffRel + uint32(nodeBuf.Len())
	strOffRel := filesOffRel + uint32(fileBuf.Len())
	dataOffRel := strOffRel + uint32(strTab.Len())
	totalSize := 0x20 + dataOffRel + uint32(dataBuf.Len())

	var hdr [64]byte
	copy(hdr[0:4], "RARC")
	binary.BigEndian.PutUint32(hdr[4:8], totalSize)
	binary.BigEndian.PutUint32(hdr[8:12], 0x20)
	binary.BigEndian.PutUint32(hdr[12:16], dataOffRel)
	binary.BigEndian.PutUint32(hdr[16:20], uint32(dataBuf.Len()))
	binary.BigEndian.PutUint32(hdr[32:36], uint32(len(nodes)))
	binary.BigEndian.PutUint32(hdr[36:40], nodesOffRel)
	binary.BigEndian.PutUint32(hdr[40:44], fileIdx)
	binary.BigEndian.PutUint32(hdr[44:48], filesOffRel)
	binary.BigEndian.PutUint32(hdr[48:52], uint32(strTab.Len()))
	binary.BigEndian.PutUint32(hdr[52:56], strOffRel)

	var arc bytes.Buffer
	arc.Write(hdr[:])
	arc.Write(nodeBuf.Bytes())
	arc.Write(fileBuf.Bytes())
	arc.Write(strTab.Bytes())
	arc.Write(dataBuf.Bytes())
	return arc.Bytes()
}

func genMozMAR(files []PayloadFile) []byte {
	var arc bytes.Buffer
	arc.WriteString("MAR1")
	arc.Write(make([]byte, 16))
	var idx bytes.Buffer
	for _, f := range files {
		off := uint32(arc.Len())
		arc.Write(f.Data)
		_ = binary.Write(&idx, binary.BigEndian, off)
		_ = binary.Write(&idx, binary.BigEndian, uint32(len(f.Data)))
		_ = binary.Write(&idx, binary.BigEndian, uint32(0o644))
		idx.WriteString(f.RelPath)
		idx.WriteByte(0)
	}
	idxOff := uint32(arc.Len())
	_ = binary.Write(&arc, binary.BigEndian, uint32(idx.Len()))
	arc.Write(idx.Bytes())
	raw := arc.Bytes()
	binary.BigEndian.PutUint32(raw[4:8], idxOff)
	binary.BigEndian.PutUint64(raw[8:16], uint64(len(raw)))
	return raw
}

func genPAK(files []PayloadFile) []byte {
	var out bytes.Buffer
	out.WriteString("PACK")
	out.Write(make([]byte, 8))
	var dir bytes.Buffer
	for _, f := range files {
		off := uint32(out.Len())
		out.Write(f.Data)
		var ent [64]byte
		copy(ent[0:56], f.RelPath)
		binary.LittleEndian.PutUint32(ent[56:60], off)
		binary.LittleEndian.PutUint32(ent[60:64], uint32(len(f.Data)))
		dir.Write(ent[:])
	}
	dirOff := uint32(out.Len())
	out.Write(dir.Bytes())
	raw := out.Bytes()
	binary.LittleEndian.PutUint32(raw[4:8], dirOff)
	binary.LittleEndian.PutUint32(raw[8:12], uint32(dir.Len()))
	return raw
}

func genFAR(version int32, use1B bool, files []PayloadFile) []byte {
	var body bytes.Buffer
	body.WriteString("FAR!byAZ")
	_ = binary.Write(&body, binary.LittleEndian, version)
	_ = binary.Write(&body, binary.LittleEndian, uint32(0)) // manifestOff placeholder
	var offs []uint32
	for _, f := range files {
		offs = append(offs, uint32(body.Len()))
		body.Write(f.Data)
	}
	mOff := uint32(body.Len())
	_ = binary.Write(&body, binary.LittleEndian, uint32(len(files)))
	for i, f := range files {
		sz := uint32(len(f.Data))
		_ = binary.Write(&body, binary.LittleEndian, sz)
		_ = binary.Write(&body, binary.LittleEndian, sz)
		_ = binary.Write(&body, binary.LittleEndian, offs[i])
		if version == 1 && use1B {
			_ = binary.Write(&body, binary.LittleEndian, uint16(len(f.RelPath)))
		} else {
			_ = binary.Write(&body, binary.LittleEndian, uint32(len(f.RelPath)))
		}
		body.WriteString(f.RelPath)
	}
	raw := body.Bytes()
	binary.LittleEndian.PutUint32(raw[12:16], mOff)
	return raw
}

func genAppleSD(magic, version uint32, name string, data []byte) []byte {
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, magic)
	_ = binary.Write(&out, binary.BigEndian, version)
	out.Write(make([]byte, 16))
	// 2 entries: Real Name (ID 3) + Data Fork (ID 1) or Resource Fork (ID 2) for AppleDouble
	_ = binary.Write(&out, binary.BigEndian, uint16(2))
	nameOff := uint32(26 + 2*12)
	dataOff := nameOff + uint32(len(name))
	_ = binary.Write(&out, binary.BigEndian, uint32(3))
	_ = binary.Write(&out, binary.BigEndian, nameOff)
	_ = binary.Write(&out, binary.BigEndian, uint32(len(name)))
	forkID := uint32(1)
	if magic == 0x00051607 {
		forkID = 2
	}
	_ = binary.Write(&out, binary.BigEndian, forkID)
	_ = binary.Write(&out, binary.BigEndian, dataOff)
	_ = binary.Write(&out, binary.BigEndian, uint32(len(data)))
	out.WriteString(name)
	out.Write(data)
	return out.Bytes()
}

func genPackItStore(name string, data []byte) []byte {
	var hdr [92]byte
	hdr[0] = byte(len(name))
	copy(hdr[1:64], name)
	copy(hdr[64:72], "TEXTttxt")
	binary.BigEndian.PutUint32(hdr[76:80], uint32(len(data)))
	binary.BigEndian.PutUint32(hdr[80:84], 0)
	var out bytes.Buffer
	out.WriteString("PMag")
	out.Write(hdr[:])
	_ = binary.Write(&out, binary.BigEndian, crc16.ChecksumXMODEM(hdr[:]))
	out.Write(data)
	_ = binary.Write(&out, binary.BigEndian, crc16.ChecksumXMODEM(data))
	out.WriteString("PEnd")
	return out.Bytes()
}

func genCPTStore(name string, data []byte) []byte {
	var body bytes.Buffer
	body.Write(make([]byte, 8))
	dataOff := uint32(body.Len())
	body.Write(data)
	dirOff := uint32(body.Len())

	var dir bytes.Buffer
	_ = binary.Write(&dir, binary.BigEndian, uint16(1))
	dir.WriteByte(0) // comment len
	dir.WriteByte(byte(len(name)))
	dir.WriteString(name)
	var meta [45]byte
	meta[0] = 1
	binary.BigEndian.PutUint32(meta[1:5], dataOff)
	copy(meta[5:13], "TEXTttxt")
	binary.BigEndian.PutUint32(meta[23:27], ^crc32.ChecksumIEEE(data))
	binary.BigEndian.PutUint32(meta[33:37], uint32(len(data)))
	binary.BigEndian.PutUint32(meta[41:45], uint32(len(data)))
	dir.Write(meta[:])

	dirBytes := dir.Bytes()
	_ = binary.Write(&body, binary.BigEndian, ^crc32.ChecksumIEEE(dirBytes))
	body.Write(dirBytes)
	raw := body.Bytes()
	raw[0] = 1
	raw[1] = 1
	binary.BigEndian.PutUint32(raw[4:8], dirOff)
	return raw
}

func genStuffItStore(name string, data []byte) []byte {
	var mhdr [112]byte
	mhdr[2] = byte(len(name))
	copy(mhdr[3:66], name)
	copy(mhdr[66:74], "TEXTttxt")
	binary.BigEndian.PutUint32(mhdr[88:92], uint32(len(data)))
	binary.BigEndian.PutUint32(mhdr[96:100], uint32(len(data)))
	binary.BigEndian.PutUint16(mhdr[102:104], crc16.ChecksumARC(data))
	binary.BigEndian.PutUint16(mhdr[110:112], crc16.ChecksumARC(mhdr[:110]))

	var arcHdr [22]byte
	copy(arcHdr[0:4], "SIT!")
	binary.BigEndian.PutUint16(arcHdr[4:6], 1)
	binary.BigEndian.PutUint32(arcHdr[6:10], uint32(22+112+len(data)))
	copy(arcHdr[10:14], "rLau")
	arcHdr[14] = 1

	var out bytes.Buffer
	out.Write(arcHdr[:])
	out.Write(mhdr[:])
	out.Write(data)
	return out.Bytes()
}

func genMacBinary(name string, data []byte) []byte {
	var hdr [128]byte
	hdr[1] = byte(len(name))
	copy(hdr[2:65], name)
	copy(hdr[65:73], "TEXTttxt")
	binary.BigEndian.PutUint32(hdr[83:87], uint32(len(data)))
	hdr[122] = 129
	hdr[123] = 129
	binary.BigEndian.PutUint16(hdr[124:126], crc16.ChecksumXMODEM(hdr[:124]))
	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(data)
	if pad := (128 - (len(data) % 128)) % 128; pad > 0 {
		out.Write(make([]byte, pad))
	}
	return out.Bytes()
}

func genBinHex(name string, data []byte) []byte {
	const alpha = "!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr"
	var raw bytes.Buffer
	raw.WriteByte(byte(len(name)))
	raw.WriteString(name)
	raw.WriteByte(0)
	raw.WriteString("TEXTttxt")
	_ = binary.Write(&raw, binary.BigEndian, uint16(0))
	_ = binary.Write(&raw, binary.BigEndian, uint32(len(data)))
	_ = binary.Write(&raw, binary.BigEndian, uint32(0))
	hdrCRC := crc16.ChecksumXMODEM(raw.Bytes())
	_ = binary.Write(&raw, binary.BigEndian, hdrCRC)
	raw.Write(data)
	_ = binary.Write(&raw, binary.BigEndian, crc16.ChecksumXMODEM(data))
	_ = binary.Write(&raw, binary.BigEndian, crc16.ChecksumXMODEM(nil))

	// Escape 0x90 as 0x90 0x00
	var rle bytes.Buffer
	for _, b := range raw.Bytes() {
		rle.WriteByte(b)
		if b == 0x90 {
			rle.WriteByte(0)
		}
	}
	src := rle.Bytes()
	var enc bytes.Buffer
	enc.WriteString("(This file must be converted with BinHex 4.0)\n:")
	col := 1
	var bitbuf uint32
	nbits := 0
	emit := func(ch byte) {
		enc.WriteByte(ch)
		col++
		if col == 64 {
			enc.WriteByte('\n')
			col = 0
		}
	}
	for _, b := range src {
		bitbuf = (bitbuf << 8) | uint32(b)
		nbits += 8
		for nbits >= 6 {
			nbits -= 6
			emit(alpha[(bitbuf>>uint(nbits))&0x3f])
		}
	}
	if nbits > 0 {
		emit(alpha[(bitbuf<<uint(6-nbits))&0x3f])
	}
	enc.WriteString(":\n")
	return enc.Bytes()
}

func genNuFXStore(files []PayloadFile) []byte {
	const attrib = 58
	var records bytes.Buffer
	for _, f := range files {
		recHdr := make([]byte, attrib+2*16)
		copy(recHdr[0:4], []byte{0x4E, 0xF5, 0x46, 0xD8})
		binary.LittleEndian.PutUint16(recHdr[6:8], attrib)
		binary.LittleEndian.PutUint16(recHdr[8:10], 3)
		binary.LittleEndian.PutUint32(recHdr[10:14], 2)
		binary.LittleEndian.PutUint16(recHdr[14:16], 1)
		binary.LittleEndian.PutUint16(recHdr[16:18], '/')
		// Thread 0: filename
		binary.LittleEndian.PutUint16(recHdr[attrib:attrib+2], 3)
		binary.LittleEndian.PutUint32(recHdr[attrib+8:attrib+12], uint32(len(f.RelPath)))
		binary.LittleEndian.PutUint32(recHdr[attrib+12:attrib+16], uint32(len(f.RelPath)))
		// Thread 1: data fork
		t1 := attrib + 16
		binary.LittleEndian.PutUint16(recHdr[t1:t1+2], 2)
		binary.LittleEndian.PutUint16(recHdr[t1+6:t1+8], crc16.ChecksumIBM3740(f.Data))
		binary.LittleEndian.PutUint32(recHdr[t1+8:t1+12], uint32(len(f.Data)))
		binary.LittleEndian.PutUint32(recHdr[t1+12:t1+16], uint32(len(f.Data)))
		binary.LittleEndian.PutUint16(recHdr[4:6], crc16.ChecksumXMODEM(recHdr[6:]))
		records.Write(recHdr)
		records.WriteString(f.RelPath)
		records.Write(f.Data)
	}
	totalLen := 48 + records.Len()
	var mhdr [48]byte
	copy(mhdr[0:6], []byte{0x4E, 0xF5, 0x46, 0xE9, 0x6C, 0xE5})
	binary.LittleEndian.PutUint32(mhdr[8:12], uint32(len(files)))
	binary.LittleEndian.PutUint16(mhdr[28:30], 2)
	binary.LittleEndian.PutUint32(mhdr[38:42], uint32(totalLen))
	binary.LittleEndian.PutUint16(mhdr[6:8], crc16.ChecksumXMODEM(mhdr[8:48]))
	var out bytes.Buffer
	out.Write(mhdr[:])
	out.Write(records.Bytes())
	return out.Bytes()
}

func genBinary2(files []PayloadFile) []byte {
	var out bytes.Buffer
	for i, f := range files {
		var hdr [128]byte
		hdr[0], hdr[1], hdr[2] = 0x0A, 0x47, 0x4C
		hdr[4] = 0x04
		hdr[18] = 0x02
		sz := uint32(len(f.Data))
		hdr[20] = byte(sz)
		hdr[21] = byte(sz >> 8)
		hdr[22] = byte(sz >> 16)
		hdr[23] = byte(len(f.RelPath))
		copy(hdr[24:88], f.RelPath)
		hdr[126] = 1
		hdr[127] = byte(len(files) - 1 - i)
		out.Write(hdr[:])
		out.Write(f.Data)
		if rem := len(f.Data) % 128; rem != 0 {
			out.Write(make([]byte, 128-rem))
		}
	}
	return out.Bytes()
}

func genLynx(name string, data []byte) []byte {
	blocks := (len(data) + 253) / 254
	if blocks == 0 {
		blocks = 1
	}
	lastLen := len(data) - (blocks-1)*254 + 1
	if len(data) == 0 {
		lastLen = 1
	}
	var dir bytes.Buffer
	dir.Write([]byte{0x01, 0x08, 0x0B, 0x08, 0x0A, 0x00, 0x99, '"', 'L', '"', 0, 0, 0, 0x0D})
	dir.WriteString(" 1  *LYNX BY GOEXTRACT*\r 1 \r")
	dir.WriteString(name)
	for i := len(name); i < 16; i++ {
		dir.WriteByte(0xA0)
	}
	fmt.Fprintf(&dir, "\r %d\rP\r %d \r", blocks, lastLen)
	for dir.Len() < 254 {
		dir.WriteByte(0)
	}
	var out bytes.Buffer
	out.Write(dir.Bytes())
	out.Write(data)
	if pad := blocks*254 - len(data); pad > 0 {
		out.Write(make([]byte, pad))
	}
	return out.Bytes()
}

func genC64ARC(name string, data []byte) []byte {
	var sum uint16
	var crc2 byte
	for _, b := range data {
		crc2++
		sum += uint16(b ^ crc2)
	}
	blocks := uint16((len(data) + 253) / 254)
	if blocks == 0 {
		blocks = 1
	}
	var out bytes.Buffer
	out.WriteByte(2) // v2
	out.WriteByte(0) // Store
	_ = binary.Write(&out, binary.LittleEndian, sum)
	sz := uint32(len(data))
	out.Write([]byte{byte(sz), byte(sz >> 8), byte(sz >> 16)})
	_ = binary.Write(&out, binary.LittleEndian, blocks)
	out.WriteByte('P')
	out.WriteByte(byte(len(name)))
	out.WriteString(name)
	out.WriteByte(0)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x1491))
	out.Write(data)
	if rem := out.Len() % 254; rem != 0 {
		out.Write(make([]byte, 254-rem))
	}
	return out.Bytes()
}

func renameFlatMax10(files []PayloadFile) []PayloadFile {
	out := make([]PayloadFile, len(files))
	for i, f := range files {
		base := filepath.Base(f.RelPath)
		if len(base) > 10 {
			base = fmt.Sprintf("F%02d.DAT", i)
		}
		out[i] = PayloadFile{RelPath: base, Data: f.Data}
	}
	return out
}

func genArcFSStore(files []PayloadFile) []byte {
	dirLen := uint32(len(files) * 36)
	dataStart := uint32(96) + dirLen
	var dir, data bytes.Buffer
	for _, f := range files {
		var rec [36]byte
		rec[0] = 0x82
		copy(rec[1:12], f.RelPath)
		binary.LittleEndian.PutUint32(rec[12:16], uint32(len(f.Data)))
		binary.LittleEndian.PutUint32(rec[16:20], 0xFFFFFF48)
		binary.LittleEndian.PutUint32(rec[20:24], 0x12345678)
		binary.LittleEndian.PutUint32(rec[24:28], (uint32(crc16.ChecksumARC(f.Data))<<16)|0x03)
		binary.LittleEndian.PutUint32(rec[28:32], uint32(len(f.Data)))
		binary.LittleEndian.PutUint32(rec[32:36], uint32(data.Len()))
		dir.Write(rec[:])
		data.Write(f.Data)
	}
	var hdr [96]byte
	copy(hdr[:8], "Archive\x00")
	binary.LittleEndian.PutUint32(hdr[8:12], dirLen)
	binary.LittleEndian.PutUint32(hdr[12:16], dataStart)
	binary.LittleEndian.PutUint32(hdr[16:20], 100)
	binary.LittleEndian.PutUint32(hdr[20:24], 100)
	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(dir.Bytes())
	out.Write(data.Bytes())
	return out.Bytes()
}

func genSparkStore(files []PayloadFile) []byte {
	var out bytes.Buffer
	for _, f := range files {
		var hdr [41]byte
		hdr[0] = 0x1A
		hdr[1] = 0x82
		copy(hdr[2:15], f.RelPath)
		binary.LittleEndian.PutUint32(hdr[15:19], uint32(len(f.Data)))
		binary.LittleEndian.PutUint16(hdr[19:21], 0x2154)
		binary.LittleEndian.PutUint16(hdr[21:23], 0x6000)
		binary.LittleEndian.PutUint16(hdr[23:25], crc16.ChecksumARC(f.Data))
		binary.LittleEndian.PutUint32(hdr[25:29], uint32(len(f.Data)))
		binary.LittleEndian.PutUint32(hdr[29:33], 0xFFFFFF48)
		binary.LittleEndian.PutUint32(hdr[33:37], 0x12345678)
		binary.LittleEndian.PutUint32(hdr[37:41], 0x00000003)
		out.Write(hdr[:])
		out.Write(f.Data)
	}
	out.Write([]byte{0x1A, 0x80})
	return out.Bytes()
}

func genDzip(files []PayloadFile, useZlib bool) []byte {
	var body bytes.Buffer
	body.Write(make([]byte, 12))
	type recInfo struct {
		ptr, size, real, crc, ftype uint32
		name                        string
	}
	var recs []recInfo
	for _, f := range files {
		ptr := uint32(body.Len())
		var comp []byte
		ftype := uint32(8) // TYPE_STORE
		if useZlib {
			var zb bytes.Buffer
			zw := zlib.NewWriter(&zb)
			_, _ = zw.Write(f.Data)
			_ = zw.Close()
			comp = zb.Bytes()
			ftype = 0 // TYPE_NORMAL
		} else {
			comp = f.Data
		}
		body.Write(comp)
		recs = append(recs, recInfo{
			ptr:   ptr,
			size:  uint32(len(comp)),
			real:  uint32(len(f.Data)),
			crc:   archiveutil.CRC32Uninverted(f.Data),
			ftype: ftype,
			name:  f.RelPath,
		})
	}
	dirOff := uint32(body.Len())
	for _, r := range recs {
		nameBytes := append([]byte(r.name), 0)
		var rec [32]byte
		binary.LittleEndian.PutUint32(rec[0:4], r.ptr)
		binary.LittleEndian.PutUint32(rec[4:8], r.size)
		binary.LittleEndian.PutUint32(rec[8:12], r.real)
		binary.LittleEndian.PutUint16(rec[12:14], uint16(len(nameBytes)))
		binary.LittleEndian.PutUint32(rec[16:20], r.crc)
		binary.LittleEndian.PutUint32(rec[20:24], r.ftype)
		binary.LittleEndian.PutUint32(rec[24:28], (20<<25)|(0<<21)|(15<<16)|(12<<11))
		binary.LittleEndian.PutUint32(rec[28:32], r.real)
		body.Write(rec[:])
		body.Write(nameBytes)
	}
	raw := body.Bytes()
	copy(raw[0:4], []byte{'D', 'Z', 3, 2})
	binary.LittleEndian.PutUint32(raw[4:8], dirOff)
	binary.LittleEndian.PutUint32(raw[8:12], uint32(len(recs)))
	return raw
}

func genUnixPack(data []byte) ([]byte, bool) {
	var buf bytes.Buffer
	buf.Write([]byte{0x1f, 0x1e})
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(data)))
	if len(data) == 0 {
		return buf.Bytes(), true
	}
	// Build a valid balanced canonical tree over all unique symbols + EOF (depth <= 9!)
	seen := make(map[byte]bool)
	var syms []byte
	for _, b := range data {
		if !seen[b] {
			seen[b] = true
			syms = append(syms, b)
		}
	}
	// N = len(syms) + 1 (including EOF). Find minimal depth d with 2^d >= N.
	nTotal := len(syms) + 1
	d := 1
	for (1 << uint(d)) < nTotal {
		d++
	}
	if d > 24 {
		return nil, false
	}
	// Number of codes at length (d-1) = 2^d - N; number at length d = 2*N - 2^d.
	nShort := (1 << uint(d)) - nTotal
	nLong := nTotal - nShort
	buf.WriteByte(byte(d))
	for lv := 0; lv < d; lv++ {
		cnt := 0
		if lv == d-2 {
			cnt = nShort
		} else if lv == d-1 {
			cnt = nLong - 2 // -2 bias
		}
		buf.WriteByte(byte(cnt))
	}
	buf.Write(syms)

	// Assign left-aligned canonical codes (longest first: nLong at d, then nShort at d-1).
	codes := make(map[int]uint64, nTotal)
	lens := make(map[int]int, nTotal)
	var prevCode uint64
	prevLen := 0
	count := 0
	// Long symbols: syms[nShort:] + EOF(-1)
	for i := nShort; i < len(syms); i++ {
		var code uint64
		if count > 0 {
			code = prevCode + 1
		}
		codes[int(syms[i])] = code
		lens[int(syms[i])] = d
		prevCode = code
		prevLen = d
		count++
	}
	// Virtual EOF is last at level d
	eofCode := prevCode + 1
	if count == 0 {
		eofCode = 0
	}
	codes[-1] = eofCode
	lens[-1] = d
	prevCode = eofCode
	prevLen = d
	count++
	// Short symbols: syms[:nShort] at length d-1
	for i := 0; i < nShort; i++ {
		code := (prevCode >> uint(prevLen-(d-1))) + 1
		codes[int(syms[i])] = code
		lens[int(syms[i])] = d - 1
		prevCode = code
		prevLen = d - 1
		count++
	}

	var cur byte
	used := 0
	emit := func(sym int) {
		c := codes[sym]
		l := lens[sym]
		for bit := l - 1; bit >= 0; bit-- {
			cur = (cur << 1) | byte((c>>uint(bit))&1)
			used++
			if used == 8 {
				buf.WriteByte(cur)
				cur = 0
				used = 0
			}
		}
	}
	for _, b := range data {
		emit(int(b))
	}
	emit(-1)
	if used > 0 {
		buf.WriteByte(cur << uint(8-used))
	}
	return buf.Bytes(), true
}

func encodeLZSSLit(data []byte) []byte {
	var b bytes.Buffer
	for i := 0; i < len(data); i += 8 {
		end := i + 8
		if end > len(data) {
			end = len(data)
		}
		b.WriteByte(0xff)
		b.Write(data[i:end])
	}
	return b.Bytes()
}

func genSZDD(data []byte, mode, missing byte) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x53, 0x5a, 0x44, 0x44, 0x88, 0xf0, 0x27, 0x33, mode, missing})
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(data)))
	b.Write(encodeLZSSLit(data))
	return b.Bytes()
}

func genSZ(data []byte) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x53, 0x5a, 0x20, 0x88, 0xf0, 0x27, 0x33, 0xd1})
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(data)))
	b.Write(encodeLZSSLit(data))
	return b.Bytes()
}

func encodeMSZIP(data []byte) []byte {
	var comp bytes.Buffer
	fw, _ := flate.NewWriter(&comp, flate.DefaultCompression)
	_, _ = fw.Write(data)
	_ = fw.Close()
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, uint16(comp.Len()+2))
	b.WriteString("CK")
	b.Write(comp.Bytes())
	return b.Bytes()
}

func genKWAJ(method uint16, name, ext string, orig, body []byte) []byte {
	var extBuf bytes.Buffer
	flags := uint16(0x0001)
	_ = binary.Write(&extBuf, binary.LittleEndian, uint32(len(orig)))
	if name != "" {
		if len(name) > 8 {
			name = name[:8]
		}
		flags |= 0x0008
		extBuf.WriteString(name)
		extBuf.WriteByte(0)
	}
	if ext != "" {
		if len(ext) > 3 {
			ext = ext[:3]
		}
		flags |= 0x0010
		extBuf.WriteString(ext)
		extBuf.WriteByte(0)
	}
	var b bytes.Buffer
	b.Write([]byte{0x4b, 0x57, 0x41, 0x4a, 0x88, 0xf0, 0x27, 0xd1})
	_ = binary.Write(&b, binary.LittleEndian, method)
	_ = binary.Write(&b, binary.LittleEndian, uint16(14+extBuf.Len()))
	_ = binary.Write(&b, binary.LittleEndian, flags)
	b.Write(extBuf.Bytes())
	b.Write(body)
	return b.Bytes()
}

func genFreeze(data []byte, isV1 bool) []byte {
	nChar := 511
	if isV1 {
		nChar = 315
	}
	t := nChar*2 - 1
	root := t - 1
	freq := make([]uint32, t+1)
	son := make([]int, t)
	prnt := make([]int, t+nChar)
	for i := 0; i < nChar; i++ {
		freq[i] = 1
		son[i] = i + t
		prnt[i+t] = i
	}
	for i, j := 0, nChar; j <= root; i, j = i+2, j+1 {
		freq[j] = freq[i] + freq[i+1]
		son[j] = i
		prnt[i] = j
		prnt[i+1] = j
	}
	freq[t] = 0xffff
	prnt[root] = 0

	reconst := func() {
		j := 0
		for i := 0; i < t; i++ {
			if son[i] >= t {
				freq[j] = (freq[i] + 1) / 2
				son[j] = son[i]
				j++
			}
		}
		for i, j := 0, nChar; j < t; i, j = i+2, j+1 {
			f := freq[i] + freq[i+1]
			freq[j] = f
			k := j - 1
			for k >= 0 && f < freq[k] {
				k--
			}
			k++
			copy(freq[k+1:j+1], freq[k:j])
			freq[k] = f
			copy(son[k+1:j+1], son[k:j])
			son[k] = i
		}
		for i := 0; i < t; i++ {
			k := son[i]
			if k >= t {
				prnt[k] = i
			} else {
				prnt[k] = i
				prnt[k+1] = i
			}
		}
	}
	update := func(c int) {
		if freq[root] == 0x8000 {
			reconst()
		}
		c = prnt[c+t]
		for {
			freq[c]++
			k := freq[c]
			l := c + 1
			if k > freq[l] {
				for k > freq[l+1] {
					l++
				}
				freq[c] = freq[l]
				freq[l] = k
				i := son[c]
				prnt[i] = l
				if i < t {
					prnt[i+1] = l
				}
				j := son[l]
				son[l] = i
				prnt[j] = c
				if j < t {
					prnt[j+1] = c
				}
				son[c] = j
				c = l
			}
			c = prnt[c]
			if c == 0 {
				break
			}
		}
	}
	var out []byte
	var bitbuf uint32
	bitlen := 0
	putLow := func(v uint32, n int) {
		if n == 0 {
			return
		}
		mask := (uint32(1) << uint(n)) - 1
		bitbuf |= (v & mask) << uint(32-n-bitlen)
		bitlen += n
		for bitlen >= 8 {
			out = append(out, byte(bitbuf>>24))
			bitbuf <<= 8
			bitlen -= 8
		}
	}
	encode := func(c int) {
		k := prnt[c+t]
		var hc uint32
		ln := 0
		for {
			hc |= uint32(k&1) << uint(ln)
			ln++
			k = prnt[k]
			if k == root {
				break
			}
		}
		if ln > 16 {
			putLow(hc>>16, ln-16)
			putLow(hc&0xffff, 16)
		} else {
			putLow(hc, ln)
		}
		update(c)
	}
	for _, b := range data {
		encode(int(b))
	}
	encode(256)
	if bitlen > 0 {
		out = append(out, byte(bitbuf>>24))
	}
	if isV1 {
		return append([]byte{0x1f, 0x9e}, out...)
	}
	hdrVal := (((((6 << 4) | 2) << 3) | 1) << 3)
	return append([]byte{0x1f, 0x9f, byte(hdrVal & 0xff), byte(hdrVal >> 8), 19}, out...)
}

func genFreezeV2(data []byte) []byte { return genFreeze(data, false) }
func genFreezeV1(data []byte) []byte { return genFreeze(data, true) }

func genEDIPack2(name string, data []byte) []byte {
	var b bytes.Buffer
	b.WriteString("EDILZSS2")
	var n13 [13]byte
	copy(n13[:12], filepath.Base(name))
	b.Write(n13[:])
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(data)))
	b.Write(encodeLZSSLit(data))
	return b.Bytes()
}

func genEDIPack1(name string, data []byte) []byte {
	var b bytes.Buffer
	b.WriteString("EDILZSS1")
	var n13 [13]byte
	copy(n13[:12], filepath.Base(name))
	b.Write(n13[:])
	b.Write(encodeLZSSLit(data))
	return b.Bytes()
}

func genQIPv2(files []PayloadFile, dclBlob []byte) []byte {
	var idx, body bytes.Buffer
	baseOff := uint32(16 + len(files)*16)
	for i, f := range files {
		_ = binary.Write(&idx, binary.LittleEndian, baseOff+uint32(body.Len()))
		idx.Write(make([]byte, 12))
		body.WriteString("QD\x00\x00")
		_ = binary.Write(&body, binary.LittleEndian, uint32(len(dclBlob)))
		_ = binary.Write(&body, binary.LittleEndian, uint16(i+1))
		_ = binary.Write(&body, binary.LittleEndian, crc32.ChecksumIEEE(f.Data))
		body.Write([]byte{0x20, 0x00, 0x60, 0x21, 0x28})
		_ = binary.Write(&body, binary.LittleEndian, uint32(len(f.Data)))
		var n13 [13]byte
		copy(n13[:12], f.RelPath)
		body.Write(n13[:])
		body.Write(dclBlob)
	}
	var out bytes.Buffer
	out.WriteString("QP")
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(files)))
	_ = binary.Write(&out, binary.LittleEndian, uint32(idx.Len()))
	out.WriteByte(0x02)
	out.Write(make([]byte, 7))
	out.Write(idx.Bytes())
	out.Write(body.Bytes())
	return out.Bytes()
}

func genQIPv1(files []PayloadFile, dclBlob []byte) []byte {
	var out bytes.Buffer
	for i, f := range files {
		out.WriteString("QD\x00\x00")
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(dclBlob)))
		_ = binary.Write(&out, binary.LittleEndian, uint16(i+1))
		out.Write([]byte{0x20, 0x00, 0x60, 0x21, 0x28})
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(f.Data)))
		var n13 [13]byte
		copy(n13[:12], f.RelPath)
		out.Write(n13[:])
		out.Write(dclBlob)
	}
	return out.Bytes()
}

func genPCShrinkV2(files []PayloadFile, dclBlob []byte) []byte {
	var hdr [58]byte
	binary.LittleEndian.PutUint16(hdr[14:16], 0x74)
	binary.LittleEndian.PutUint16(hdr[16:18], uint16(len(files)))
	binary.LittleEndian.PutUint16(hdr[18:20], 0x74)
	var out bytes.Buffer
	out.Write(hdr[:])
	for _, f := range files {
		var mh [168]byte
		copy(mh[0:127], f.RelPath)
		binary.LittleEndian.PutUint32(mh[136:140], uint32(len(dclBlob)))
		out.Write(mh[:])
		out.Write(dclBlob)
	}
	return out.Bytes()
}

func genPCShrinkV1(files []PayloadFile, dclBlob []byte) []byte {
	var hdr [56]byte
	hdr[13] = 0x74
	binary.LittleEndian.PutUint16(hdr[14:16], uint16(len(files)))
	hdr[16] = 0x74
	var out bytes.Buffer
	out.Write(hdr[:])
	for _, f := range files {
		var mh [48]byte
		copy(mh[0:13], f.RelPath)
		binary.LittleEndian.PutUint32(mh[20:24], uint32(len(dclBlob)))
		out.Write(mh[:])
		out.Write(dclBlob)
	}
	return out.Bytes()
}

func genZPK2(files []PayloadFile, dclBlob []byte) []byte {
	var out bytes.Buffer
	out.WriteString("zpk2")
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(files)))
	dataOff := uint32(6 + len(files)*33)
	for _, f := range files {
		var rec [33]byte
		copy(rec[0:12], f.RelPath)
		binary.LittleEndian.PutUint32(rec[13:17], dataOff)
		binary.LittleEndian.PutUint32(rec[17:21], uint32(len(dclBlob)))
		binary.LittleEndian.PutUint32(rec[29:33], uint32(len(f.Data)))
		out.Write(rec[:])
		dataOff += uint32(len(dclBlob))
	}
	for range files {
		out.Write(dclBlob)
	}
	return out.Bytes()
}

func genISZ(files []PayloadFile, dclBlob []byte) []byte {
	const dataStart = 255
	var dataBuf bytes.Buffer
	var fileBuf bytes.Buffer
	for _, f := range files {
		off := uint32(dataStart + dataBuf.Len())
		dataBuf.Write(dclBlob)
		fileBuf.WriteByte(0)
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(0))
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint32(len(f.Data)))
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint32(len(dclBlob)))
		_ = binary.Write(&fileBuf, binary.LittleEndian, off)
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(0x2154))
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(0x6000))
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint32(0))
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(30+len(f.RelPath)))
		fileBuf.Write([]byte{0, 0, 0, 0, byte(len(f.RelPath))})
		fileBuf.WriteString(f.RelPath)
	}
	dirPos := uint32(dataStart + dataBuf.Len())
	var dirBuf bytes.Buffer
	_ = binary.Write(&dirBuf, binary.LittleEndian, uint16(len(files)))
	_ = binary.Write(&dirBuf, binary.LittleEndian, uint16(6))
	_ = binary.Write(&dirBuf, binary.LittleEndian, uint16(0))
	filePos := dirPos + uint32(dirBuf.Len())

	hdr := make([]byte, dataStart)
	binary.LittleEndian.PutUint32(hdr[0:4], 0x8C655D13)
	copy(hdr[4:8], []byte{0x3A, 0x01, 0x02, 0x00})
	binary.LittleEndian.PutUint16(hdr[12:14], uint16(len(files)))
	binary.LittleEndian.PutUint32(hdr[41:45], dirPos)
	binary.LittleEndian.PutUint16(hdr[49:51], 1)
	binary.LittleEndian.PutUint32(hdr[51:55], filePos)

	var out bytes.Buffer
	out.Write(hdr)
	out.Write(dataBuf.Bytes())
	out.Write(dirBuf.Bytes())
	out.Write(fileBuf.Bytes())
	return out.Bytes()
}

func genDIET(data []byte, v144 bool) []byte {
	var out []byte
	flagPos := 0
	var flagVal uint16
	bitIdx := 0
	inited := false
	putBit := func(b byte) {
		if !inited {
			flagPos = len(out)
			out = append(out, 0, 0)
			inited = true
		}
		if b != 0 {
			flagVal |= 1 << uint(bitIdx)
		}
		bitIdx++
		if bitIdx == 16 {
			binary.LittleEndian.PutUint16(out[flagPos:flagPos+2], flagVal)
			flagVal = 0
			bitIdx = 0
			flagPos = len(out)
			out = append(out, 0, 0)
		}
	}
	for _, ch := range data {
		putBit(1)
		out = append(out, ch)
	}
	putBit(0)
	putBit(0)
	out = append(out, 0xff)
	putBit(0)
	putBit(0)
	if inited {
		binary.LittleEndian.PutUint16(out[flagPos:flagPos+2], flagVal)
	}

	var buf bytes.Buffer
	if v144 {
		buf.Write([]byte{0xb4, 0x4c, 0xcd, 0x21, 0x9d, 0x89, 'd', 'l', 'z'})
	} else {
		buf.Write([]byte{0x9d, 0x89, 'd', 'l', 'z'})
	}
	buf.WriteByte(byte((len(out) >> 16) & 0x0f))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(out)&0xffff))
	_ = binary.Write(&buf, binary.LittleEndian, crc16.ChecksumARC(out))
	buf.WriteByte(byte((len(data) >> 14) & 0xfc))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(data)&0xffff))
	buf.Write(out)
	return buf.Bytes()
}

func encodeIBMLZWLiteral(data []byte) []byte {
	codes := make([]uint16, 0, len(data)+1)
	for _, b := range data {
		codes = append(codes, uint16(b)+1)
	}
	codes = append(codes, 0)
	var out []byte
	for i := 0; i < len(codes); i += 2 {
		c0 := codes[i] & 0x0fff
		if i+1 < len(codes) {
			c1 := codes[i+1] & 0x0fff
			out = append(out, byte(c0>>4), byte(((c0&0x0f)<<4)|(c1>>8)), byte(c1&0xff))
		} else {
			out = append(out, byte(c0>>4), byte((c0&0x0f)<<4))
		}
	}
	return out
}

func genOS2PackFFFE(files []PayloadFile) []byte {
	var chunks [][]byte
	for _, f := range files {
		comp := encodeIBMLZWLiteral(f.Data)
		var b bytes.Buffer
		b.Write([]byte{0xa5, 0x96, 0xfe, 0xff, 0x21, 0x28, 0x00, 0x60, 0x20, 0, 0, 0})
		_ = binary.Write(&b, binary.LittleEndian, uint32(0)) // eaPos
		_ = binary.Write(&b, binary.LittleEndian, uint32(len(f.Data)))
		_ = binary.Write(&b, binary.LittleEndian, uint32(0)) // nextPos patched below
		_ = binary.Write(&b, binary.LittleEndian, uint16(len(f.RelPath)))
		b.WriteString(f.RelPath)
		b.Write(comp)
		chunks = append(chunks, b.Bytes())
	}
	var out bytes.Buffer
	offset := uint32(0)
	for i, ch := range chunks {
		if i < len(chunks)-1 {
			binary.LittleEndian.PutUint32(ch[20:24], offset+uint32(len(ch)))
		}
		out.Write(ch)
		offset += uint32(len(ch))
	}
	return out.Bytes()
}

func genOS2PackFFFF(name string, data []byte) []byte {
	var b bytes.Buffer
	b.Write([]byte{0xa5, 0x96, 0xff, 0xff, 0x21, 0x28, 0x00, 0x60, 0x20, 0, 0, 0, 0, 0, 0})
	b.WriteString(filepath.Base(name))
	b.WriteByte(0)
	b.Write(encodeIBMLZWLiteral(data))
	return b.Bytes()
}

func genUUE(name string, data []byte) []byte {
	encChar := func(v byte) byte {
		if v == 0 {
			return '`'
		}
		return v + 32
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "begin 644 %s\n", filepath.Base(name))
	for i := 0; i < len(data); i += 45 {
		end := i + 45
		if end > len(data) {
			end = len(data)
		}
		chunk := data[i:end]
		out.WriteByte(encChar(byte(len(chunk))))
		for j := 0; j < len(chunk); j += 3 {
			var b0, b1, b2 byte
			b0 = chunk[j]
			if j+1 < len(chunk) {
				b1 = chunk[j+1]
			}
			if j+2 < len(chunk) {
				b2 = chunk[j+2]
			}
			out.WriteByte(encChar(b0 >> 2))
			out.WriteByte(encChar(((b0 << 4) | (b1 >> 4)) & 0x3f))
			out.WriteByte(encChar(((b1 << 2) | (b2 >> 6)) & 0x3f))
			out.WriteByte(encChar(b2 & 0x3f))
		}
		out.WriteByte('\n')
	}
	out.WriteString("`\nend\n")
	return out.Bytes()
}

func genXXE(name string, data []byte) []byte {
	const alpha = "+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	var out bytes.Buffer
	fmt.Fprintf(&out, "begin 644 %s\n", filepath.Base(name))
	for i := 0; i < len(data); i += 45 {
		end := i + 45
		if end > len(data) {
			end = len(data)
		}
		chunk := data[i:end]
		out.WriteByte(alpha[len(chunk)])
		for j := 0; j < len(chunk); j += 3 {
			var b0, b1, b2 byte
			b0 = chunk[j]
			if j+1 < len(chunk) {
				b1 = chunk[j+1]
			}
			if j+2 < len(chunk) {
				b2 = chunk[j+2]
			}
			out.WriteByte(alpha[b0>>2])
			out.WriteByte(alpha[((b0<<4)|(b1>>4))&0x3f])
			out.WriteByte(alpha[((b1<<2)|(b2>>6))&0x3f])
			out.WriteByte(alpha[b2&0x3f])
		}
		out.WriteByte('\n')
	}
	out.WriteString("+\nend\n")
	return out.Bytes()
}

func genLBR(files []PayloadFile) []byte {
	dirSectors := (len(files) + 1 + 3) / 4
	dirBytes := make([]byte, dirSectors*128)
	// Slot 0: directory entry
	dirBytes[0] = 0
	copy(dirBytes[1:12], "           ")
	binary.LittleEndian.PutUint16(dirBytes[14:16], uint16(dirSectors))

	var dataSectors bytes.Buffer
	curSec := uint16(dirSectors)
	for i, f := range files {
		slot := dirBytes[(i+1)*32 : (i+2)*32]
		slot[0] = 0
		base := strings.ToUpper(filepath.Base(f.RelPath))
		ext := ""
		if dot := strings.LastIndexByte(base, '.'); dot >= 0 {
			ext = base[dot+1:]
			base = base[:dot]
		}
		for k := 1; k < 12; k++ {
			slot[k] = ' '
		}
		copy(slot[1:9], base)
		copy(slot[9:12], ext)
		secs := (len(f.Data) + 127) / 128
		pad := secs*128 - len(f.Data)
		padded := append(append([]byte(nil), f.Data...), make([]byte, pad)...)
		binary.LittleEndian.PutUint16(slot[12:14], curSec)
		binary.LittleEndian.PutUint16(slot[14:16], uint16(secs))
		binary.LittleEndian.PutUint16(slot[16:18], crc16.ChecksumXMODEM(padded))
		slot[26] = byte(pad)
		dataSectors.Write(padded)
		curSec += uint16(secs)
	}
	// Mark unused trailing slots as 0xFF
	for s := len(files) + 1; s < dirSectors*4; s++ {
		dirBytes[s*32] = 0xff
	}
	binary.LittleEndian.PutUint16(dirBytes[16:18], crc16.ChecksumXMODEM(dirBytes))
	return append(dirBytes, dataSectors.Bytes()...)
}

func genACEStore(files []PayloadFile) []byte {
	wrap := func(body []byte) []byte {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.LittleEndian, uint16(^crc32.ChecksumIEEE(body)))
		_ = binary.Write(&b, binary.LittleEndian, uint16(len(body)))
		b.Write(body)
		return b.Bytes()
	}
	var mainBody bytes.Buffer
	mainBody.WriteByte(0)
	_ = binary.Write(&mainBody, binary.LittleEndian, uint16(1<<8)) // V20FORMAT
	mainBody.WriteString("**ACE**")
	mainBody.Write([]byte{20, 20, 2, 0})
	_ = binary.Write(&mainBody, binary.LittleEndian, uint32(0x28416000))
	mainBody.Write(make([]byte, 9))

	var out bytes.Buffer
	out.Write(wrap(mainBody.Bytes()))
	for _, f := range files {
		var fb bytes.Buffer
		fb.WriteByte(1)
		_ = binary.Write(&fb, binary.LittleEndian, uint16(1)) // ADDSIZE
		_ = binary.Write(&fb, binary.LittleEndian, uint32(len(f.Data)))
		_ = binary.Write(&fb, binary.LittleEndian, uint32(len(f.Data)))
		_ = binary.Write(&fb, binary.LittleEndian, uint32(0x28416000))
		_ = binary.Write(&fb, binary.LittleEndian, uint32(0x20))
		_ = binary.Write(&fb, binary.LittleEndian, ^crc32.ChecksumIEEE(f.Data))
		fb.Write([]byte{0, 0}) // Store
		_ = binary.Write(&fb, binary.LittleEndian, uint16(5))
		_ = binary.Write(&fb, binary.LittleEndian, uint16(0))
		_ = binary.Write(&fb, binary.LittleEndian, uint16(len(f.RelPath)))
		fb.WriteString(f.RelPath)
		out.Write(wrap(fb.Bytes()))
		out.Write(f.Data)
	}
	return out.Bytes()
}

func genALZ(files []PayloadFile, deflate bool) []byte {
	var out bytes.Buffer
	out.Write([]byte{'A', 'L', 'Z', 0x01, 0x0a, 0x00, 0x00, 0x00})
	for _, f := range files {
		var payload []byte
		meth := byte(0)
		if deflate {
			var cb bytes.Buffer
			fw, _ := flate.NewWriter(&cb, flate.DefaultCompression)
			_, _ = fw.Write(f.Data)
			_ = fw.Close()
			payload = cb.Bytes()
			meth = 2
		} else {
			payload = f.Data
		}
		out.Write([]byte{'B', 'L', 'Z', 0x01})
		_ = binary.Write(&out, binary.LittleEndian, uint16(len(f.RelPath)))
		out.WriteByte(0x20) // attr
		_ = binary.Write(&out, binary.LittleEndian, uint32(0x28416000))
		out.WriteByte(0x40) // 4-byte sizes
		out.WriteByte(0x00) // unknown
		out.WriteByte(meth)
		out.WriteByte(0x00) // comp byte2
		_ = binary.Write(&out, binary.LittleEndian, crc32.ChecksumIEEE(f.Data))
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(payload)))
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(f.Data)))
		out.WriteString(f.RelPath)
		out.Write(payload)
	}
	out.Write([]byte{'C', 'L', 'Z', 0x01, 'C', 'L', 'Z', 0x02})
	return out.Bytes()
}

func genEGG(files []PayloadFile, deflate bool) []byte {
	var out bytes.Buffer
	// EGG header: "EGGA" + version 0x0100 + headerID + reserved + end-of-extra
	out.Write([]byte{'E', 'G', 'G', 'A'})
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x0100))
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x08E28222)) // end of header

	for i, f := range files {
		// File header magic 0x0A8590E3
		_ = binary.Write(&out, binary.LittleEndian, uint32(0x0A8590E3))
		_ = binary.Write(&out, binary.LittleEndian, uint32(i+1))
		_ = binary.Write(&out, binary.LittleEndian, uint64(len(f.Data)))
		// Filename extra header 0x0A8591AC
		_ = binary.Write(&out, binary.LittleEndian, uint32(0x0A8591AC))
		out.WriteByte(0) // flags
		_ = binary.Write(&out, binary.LittleEndian, uint16(len(f.RelPath)))
		out.WriteString(f.RelPath)
		// End of file extra headers
		_ = binary.Write(&out, binary.LittleEndian, uint32(0x08E28222))

		var comp []byte
		meth := byte(0)
		if deflate {
			var cb bytes.Buffer
			fw, _ := flate.NewWriter(&cb, flate.DefaultCompression)
			_, _ = fw.Write(f.Data)
			_ = fw.Close()
			comp = cb.Bytes()
			meth = 1
		} else {
			comp = f.Data
		}
		// Block header 0x02B50C13
		_ = binary.Write(&out, binary.LittleEndian, uint32(0x02B50C13))
		out.WriteByte(meth)
		out.WriteByte(0) // hint
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(f.Data)))
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(comp)))
		_ = binary.Write(&out, binary.LittleEndian, crc32.ChecksumIEEE(f.Data))
		_ = binary.Write(&out, binary.LittleEndian, uint32(0x08E28222))
		out.Write(comp)
	}
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x08E28222))
	return out.Bytes()
}

// --- Nested directory tree helper & synthetic nested encoders ---

type nestedTree struct {
	name  string
	dirs  map[string]*nestedTree
	files []PayloadFile
}

func buildNestedTree(files []PayloadFile) *nestedTree {
	root := &nestedTree{dirs: map[string]*nestedTree{}}
	for _, f := range files {
		parts := strings.Split(strings.TrimLeft(f.RelPath, "/"), "/")
		cur := root
		for _, d := range parts[:len(parts)-1] {
			sub, ok := cur.dirs[d]
			if !ok {
				sub = &nestedTree{name: d, dirs: map[string]*nestedTree{}}
				cur.dirs[d] = sub
			}
			cur = sub
		}
		cur.files = append(cur.files, PayloadFile{RelPath: parts[len(parts)-1], Data: f.Data})
	}
	return root
}

func sortedSubdirNames(n *nestedTree) []string {
	keys := make([]string, 0, len(n.dirs))
	for k := range n.dirs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func countTreeEntries(n *nestedTree) int {
	total := len(n.files)
	for _, sub := range n.dirs {
		total += 1 + countTreeEntries(sub)
	}
	return total
}

func genCPTNestedStore(files []PayloadFile) []byte {
	tree := buildNestedTree(files)
	var body bytes.Buffer
	body.Write(make([]byte, 8))
	var dir bytes.Buffer
	totalEntries := uint16(countTreeEntries(tree))
	_ = binary.Write(&dir, binary.BigEndian, totalEntries)
	dir.WriteByte(0) // comment len

	var emit func(n *nestedTree)
	emit = func(n *nestedTree) {
		for _, f := range n.files {
			dataOff := uint32(body.Len())
			body.Write(f.Data)
			dir.WriteByte(byte(len(f.RelPath)))
			dir.WriteString(f.RelPath)
			var meta [45]byte
			meta[0] = 1
			binary.BigEndian.PutUint32(meta[1:5], dataOff)
			copy(meta[5:13], "TEXTttxt")
			binary.BigEndian.PutUint32(meta[23:27], ^crc32.ChecksumIEEE(f.Data))
			binary.BigEndian.PutUint32(meta[33:37], uint32(len(f.Data)))
			binary.BigEndian.PutUint32(meta[41:45], uint32(len(f.Data)))
			dir.Write(meta[:])
		}
		for _, dn := range sortedSubdirNames(n) {
			sub := n.dirs[dn]
			dir.WriteByte(byte(len(dn)) | 0x80)
			dir.WriteString(dn)
			_ = binary.Write(&dir, binary.BigEndian, uint16(countTreeEntries(sub)))
			emit(sub)
		}
	}
	emit(tree)

	dirOff := uint32(body.Len())
	dirBytes := dir.Bytes()
	_ = binary.Write(&body, binary.BigEndian, ^crc32.ChecksumIEEE(dirBytes))
	body.Write(dirBytes)
	raw := body.Bytes()
	raw[0] = 1
	raw[1] = 1
	binary.BigEndian.PutUint32(raw[4:8], dirOff)
	return raw
}

func genStuffItNestedStore(files []PayloadFile) []byte {
	tree := buildNestedTree(files)
	var payload bytes.Buffer
	var emit func(n *nestedTree)
	emit = func(n *nestedTree) {
		for _, f := range n.files {
			var mhdr [112]byte
			mhdr[2] = byte(len(f.RelPath))
			copy(mhdr[3:66], f.RelPath)
			copy(mhdr[66:74], "TEXTttxt")
			binary.BigEndian.PutUint32(mhdr[88:92], uint32(len(f.Data)))
			binary.BigEndian.PutUint32(mhdr[96:100], uint32(len(f.Data)))
			binary.BigEndian.PutUint16(mhdr[102:104], crc16.ChecksumARC(f.Data))
			binary.BigEndian.PutUint16(mhdr[110:112], crc16.ChecksumARC(mhdr[:110]))
			payload.Write(mhdr[:])
			payload.Write(f.Data)
		}
		for _, dn := range sortedSubdirNames(n) {
			sub := n.dirs[dn]
			var startHdr [112]byte
			startHdr[0] = 0x20
			startHdr[1] = 0x20
			startHdr[2] = byte(len(dn))
			copy(startHdr[3:66], dn)
			binary.BigEndian.PutUint16(startHdr[110:112], crc16.ChecksumARC(startHdr[:110]))
			payload.Write(startHdr[:])
			emit(sub)
			var endHdr [112]byte
			endHdr[0] = 0x21
			endHdr[1] = 0x21
			binary.BigEndian.PutUint16(endHdr[110:112], crc16.ChecksumARC(endHdr[:110]))
			payload.Write(endHdr[:])
		}
	}
	emit(tree)

	var arcHdr [22]byte
	copy(arcHdr[0:4], "SIT!")
	binary.BigEndian.PutUint16(arcHdr[4:6], uint16(len(files)))
	binary.BigEndian.PutUint32(arcHdr[6:10], uint32(22+payload.Len()))
	copy(arcHdr[10:14], "rLau")
	arcHdr[14] = 1
	return append(arcHdr[:], payload.Bytes()...)
}

func genArcFSNestedStore(files []PayloadFile) []byte {
	tree := buildNestedTree(files)
	var dir, data bytes.Buffer
	var emit func(n *nestedTree)
	emit = func(n *nestedTree) {
		for _, f := range n.files {
			var rec [36]byte
			rec[0] = 0x82
			copy(rec[1:12], f.RelPath)
			binary.LittleEndian.PutUint32(rec[12:16], uint32(len(f.Data)))
			binary.LittleEndian.PutUint32(rec[16:20], 0xFFFFFF48)
			binary.LittleEndian.PutUint32(rec[20:24], 0x12345678)
			binary.LittleEndian.PutUint32(rec[24:28], (uint32(crc16.ChecksumARC(f.Data))<<16)|0x03)
			binary.LittleEndian.PutUint32(rec[28:32], uint32(len(f.Data)))
			binary.LittleEndian.PutUint32(rec[32:36], uint32(data.Len()))
			dir.Write(rec[:])
			data.Write(f.Data)
		}
		for _, dn := range sortedSubdirNames(n) {
			var drec [36]byte
			drec[0] = 0x82
			copy(drec[1:12], dn)
			binary.LittleEndian.PutUint32(drec[16:20], 0xFFFFFF48)
			binary.LittleEndian.PutUint32(drec[20:24], 0x12345678)
			binary.LittleEndian.PutUint32(drec[32:36], 0x80000000)
			dir.Write(drec[:])
			emit(n.dirs[dn])
			var endRec [36]byte
			endRec[0] = 0x00 // arcfsEndDir
			dir.Write(endRec[:])
		}
	}
	emit(tree)

	dirLen := uint32(dir.Len())
	dataStart := uint32(96) + dirLen
	var hdr [96]byte
	copy(hdr[:8], "Archive\x00")
	binary.LittleEndian.PutUint32(hdr[8:12], dirLen)
	binary.LittleEndian.PutUint32(hdr[12:16], dataStart)
	binary.LittleEndian.PutUint32(hdr[16:20], 100)
	binary.LittleEndian.PutUint32(hdr[20:24], 100)
	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(dir.Bytes())
	out.Write(data.Bytes())
	return out.Bytes()
}

func genSparkNestedStore(files []PayloadFile) []byte {
	tree := buildNestedTree(files)
	var emit func(n *nestedTree) []byte
	emit = func(n *nestedTree) []byte {
		var out bytes.Buffer
		for _, f := range n.files {
			var hdr [41]byte
			hdr[0] = 0x1A
			hdr[1] = 0x82
			copy(hdr[2:15], f.RelPath)
			binary.LittleEndian.PutUint32(hdr[15:19], uint32(len(f.Data)))
			binary.LittleEndian.PutUint16(hdr[19:21], 0x2154)
			binary.LittleEndian.PutUint16(hdr[21:23], 0x6000)
			binary.LittleEndian.PutUint16(hdr[23:25], crc16.ChecksumARC(f.Data))
			binary.LittleEndian.PutUint32(hdr[25:29], uint32(len(f.Data)))
			binary.LittleEndian.PutUint32(hdr[29:33], 0xFFFFFF48)
			binary.LittleEndian.PutUint32(hdr[33:37], 0x12345678)
			binary.LittleEndian.PutUint32(hdr[37:41], 0x00000003)
			out.Write(hdr[:])
			out.Write(f.Data)
		}
		for _, dn := range sortedSubdirNames(n) {
			subData := emit(n.dirs[dn])
			var hdr [41]byte
			hdr[0] = 0x1A
			hdr[1] = 0x82
			copy(hdr[2:15], dn)
			binary.LittleEndian.PutUint32(hdr[15:19], uint32(len(subData)))
			binary.LittleEndian.PutUint16(hdr[19:21], 0x2154)
			binary.LittleEndian.PutUint16(hdr[21:23], 0x6000)
			binary.LittleEndian.PutUint16(hdr[23:25], crc16.ChecksumARC(subData))
			binary.LittleEndian.PutUint32(hdr[25:29], uint32(len(subData)))
			binary.LittleEndian.PutUint32(hdr[29:33], 0xFFFDDC00) // RISC OS filetype 0xDDC = Spark subdir
			binary.LittleEndian.PutUint32(hdr[33:37], 0x12345678)
			binary.LittleEndian.PutUint32(hdr[37:41], 0x00000003)
			out.Write(hdr[:])
			out.Write(subData)
		}
		out.Write([]byte{0x1A, 0x80})
		return out.Bytes()
	}
	return emit(tree)
}

func genISZNested(files []PayloadFile, dclBlob []byte) []byte {
	const dataStart = 255
	dirList := []string{""}
	dirIdxMap := map[string]uint16{"": 0}
	for _, f := range files {
		d := filepath.ToSlash(filepath.Dir(f.RelPath))
		if d == "." {
			d = ""
		}
		if _, ok := dirIdxMap[d]; !ok {
			dirIdxMap[d] = uint16(len(dirList))
			dirList = append(dirList, d)
		}
	}

	var dataBuf, fileBuf bytes.Buffer
	for _, f := range files {
		d := filepath.ToSlash(filepath.Dir(f.RelPath))
		if d == "." {
			d = ""
		}
		base := filepath.Base(f.RelPath)
		off := uint32(dataStart + dataBuf.Len())
		dataBuf.Write(dclBlob)
		fileBuf.WriteByte(0)
		_ = binary.Write(&fileBuf, binary.LittleEndian, dirIdxMap[d])
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint32(len(f.Data)))
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint32(len(dclBlob)))
		_ = binary.Write(&fileBuf, binary.LittleEndian, off)
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(0x2154))
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(0x6000))
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint32(0))
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(30+len(base)))
		fileBuf.Write([]byte{0, 0, 0, 0, byte(len(base))})
		fileBuf.WriteString(base)
	}

	dirPos := uint32(dataStart + dataBuf.Len())
	var dirBuf bytes.Buffer
	for _, d := range dirList {
		dosDir := strings.ReplaceAll(d, "/", `\`)
		_ = binary.Write(&dirBuf, binary.LittleEndian, uint16(0))
		_ = binary.Write(&dirBuf, binary.LittleEndian, uint16(6+len(dosDir)))
		_ = binary.Write(&dirBuf, binary.LittleEndian, uint16(len(dosDir)))
		dirBuf.WriteString(dosDir)
	}
	filePos := dirPos + uint32(dirBuf.Len())

	hdr := make([]byte, dataStart)
	binary.LittleEndian.PutUint32(hdr[0:4], 0x8C655D13)
	copy(hdr[4:8], []byte{0x3A, 0x01, 0x02, 0x00})
	binary.LittleEndian.PutUint16(hdr[12:14], uint16(len(files)))
	binary.LittleEndian.PutUint32(hdr[41:45], dirPos)
	binary.LittleEndian.PutUint16(hdr[49:51], uint16(len(dirList)))
	binary.LittleEndian.PutUint32(hdr[51:55], filePos)

	var out bytes.Buffer
	out.Write(hdr)
	out.Write(dataBuf.Bytes())
	out.Write(dirBuf.Bytes())
	out.Write(fileBuf.Bytes())
	return out.Bytes()
}

func genCMZNestedDCL(files []PayloadFile, dclBlob []byte) []byte {
	var out bytes.Buffer
	for _, f := range files {
		var hdr [20]byte
		copy(hdr[0:4], "Clay")
		binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(dclBlob)))
		binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(f.Data)))
		hdr[16] = byte(len(f.RelPath))
		out.Write(hdr[:])
		out.WriteString(f.RelPath)
		out.Write(dclBlob)
	}
	return out.Bytes()
}

func genARXNestedStore(files []PayloadFile) []byte {
	var out bytes.Buffer
	for _, f := range files {
		dosName := strings.ReplaceAll(f.RelPath, "/", `\`)
		hdr := make([]byte, 22+len(dosName))
		copy(hdr[0:5], "-lh1-")
		hdr[5] = 0
		binary.LittleEndian.PutUint32(hdr[6:10], 0) // 0 => Store uncompressed
		binary.LittleEndian.PutUint32(hdr[10:14], uint32(len(f.Data)))
		binary.LittleEndian.PutUint16(hdr[14:16], 0x6000)
		binary.LittleEndian.PutUint16(hdr[16:18], 0x2154)
		hdr[18] = 0x20
		hdr[19] = 0
		hdr[20] = byte(len(dosName))
		copy(hdr[21:21+len(dosName)], dosName)
		hdr[21+len(dosName)] = byte(crc16.ChecksumARC(f.Data) & 0xff)
		var sum byte
		for _, b := range hdr {
			sum += b
		}
		out.WriteByte(byte(len(hdr)))
		out.WriteByte(sum)
		out.Write(hdr)
		out.Write(f.Data)
	}
	out.WriteByte(0)
	return out.Bytes()
}

func genASDV1Nested(files []PayloadFile) []byte {
	var out bytes.Buffer
	out.WriteString("ASD01\x1a")
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(files)))
	var stream bytes.Buffer
	for _, f := range files {
		out.WriteByte(byte(len(f.RelPath)))
		out.WriteString(f.RelPath)
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(f.Data)))
		_ = binary.Write(&out, binary.LittleEndian, crc32.ChecksumIEEE(f.Data))
		_ = binary.Write(&out, binary.LittleEndian, uint32(0x28416000))
		_ = binary.Write(&out, binary.LittleEndian, uint16(0x20))
		stream.Write(f.Data)
	}
	// ASD v1 LZSS literal-only encoding: extraByte=0, then 0x00 control byte per 8 literals.
	out.WriteByte(0)
	raw := stream.Bytes()
	for i := 0; i < len(raw); i += 8 {
		end := i + 8
		if end > len(raw) {
			end = len(raw)
		}
		out.WriteByte(0x00)
		out.Write(raw[i:end])
	}
	return out.Bytes()
}

func genCRUNested(files []PayloadFile) []byte {
	var paths []string
	pathIdx := map[string]byte{}
	for _, f := range files {
		d := filepath.ToSlash(filepath.Dir(f.RelPath))
		if d == "." {
			continue
		}
		if _, ok := pathIdx[d]; !ok {
			paths = append(paths, d)
			pathIdx[d] = byte(len(paths)) // 1-based
		}
	}
	var dataBuf, dirBuf, pathBuf bytes.Buffer
	for _, f := range files {
		d := filepath.ToSlash(filepath.Dir(f.RelPath))
		var pnum byte
		if d != "." {
			pnum = pathIdx[d]
		}
		var rec [24]byte
		rec[0] = pnum
		rec[1] = 0x20
		binary.LittleEndian.PutUint16(rec[2:4], 0x6000)
		binary.LittleEndian.PutUint16(rec[4:6], 0x2154)
		binary.LittleEndian.PutUint32(rec[6:10], uint32(len(f.Data)))
		copy(rec[10:22], filepath.Base(f.RelPath))
		dirBuf.Write(rec[:])
		dataBuf.Write(f.Data)
	}
	for _, p := range paths {
		pathBuf.WriteString(strings.ReplaceAll(p, "/", `\`))
		pathBuf.WriteByte(0)
	}
	var hdr [26]byte
	copy(hdr[0:13], []byte("CRUSH v1.8\n\x1a\x00"))
	binary.LittleEndian.PutUint16(hdr[16:18], uint16(len(paths)))
	binary.LittleEndian.PutUint16(hdr[18:20], uint16(len(files)))
	binary.LittleEndian.PutUint32(hdr[22:26], uint32(26+dataBuf.Len()))
	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(dataBuf.Bytes())
	out.Write(dirBuf.Bytes())
	out.Write(pathBuf.Bytes())
	return out.Bytes()
}

func genLZXNestedStore(files []PayloadFile) []byte {
	var out bytes.Buffer
	out.Write([]byte{'L', 'Z', 'X', 0, 0, 0, 0, 0, 0, 0})
	for _, f := range files {
		hdr := make([]byte, 31+len(f.RelPath))
		binary.LittleEndian.PutUint32(hdr[2:6], uint32(len(f.Data)))
		binary.LittleEndian.PutUint32(hdr[6:10], uint32(len(f.Data)))
		hdr[11] = 0 // Store
		binary.LittleEndian.PutUint32(hdr[22:26], crc32.ChecksumIEEE(f.Data))
		hdr[30] = byte(len(f.RelPath))
		copy(hdr[31:], f.RelPath)
		binary.LittleEndian.PutUint32(hdr[26:30], crc32.ChecksumIEEE(hdr))
		out.Write(hdr)
		out.Write(f.Data)
	}
	return out.Bytes()
}

func genMARNestedStore(files []PayloadFile) []byte {
	var out bytes.Buffer
	out.WriteString("MAr0")
	for _, f := range files {
		_ = binary.Write(&out, binary.BigEndian, uint16(22+len(f.RelPath)))
		_ = binary.Write(&out, binary.BigEndian, uint32(len(f.Data)))
		_ = binary.Write(&out, binary.BigEndian, uint16(len(f.RelPath)))
		out.WriteString(f.RelPath)
		_ = binary.Write(&out, binary.BigEndian, uint32(len(f.Data)))
		out.WriteByte(0) // Store
		out.WriteByte(0) // Delta 0
		_ = binary.Write(&out, binary.BigEndian, adler32.Checksum(f.Data))
		_ = binary.Write(&out, binary.BigEndian, uint32(0))
		out.Write(f.Data)
	}
	return out.Bytes()
}

func genPAQNestedStore(files []PayloadFile) []byte {
	tree := buildNestedTree(files)
	paqMagic := [8]byte{0xA0, 0x38, 0x2D, 0x27, 0x26, 0x8C, 0xB7, 0xBE}
	xorKey := binary.LittleEndian.Uint16(paqMagic[0:2])

	encodePAQStore := func(plain []byte) ([]byte, uint32) {
		var out bytes.Buffer
		var bx, dx uint16
		rem := len(plain)
		pos := 0
		for rem > 0 {
			chunk := rem
			if chunk > 0xFF00 {
				chunk = 0xFF00
			}
			padded := (chunk + 1) &^ 1
			buf := make([]byte, padded)
			copy(buf, plain[pos:pos+chunk])
			ax := xorKey
			for i := 0; i+1 < padded; i += 2 {
				w := binary.LittleEndian.Uint16(buf[i : i+2])
				sum := uint32(bx) + uint32(w)
				bx = uint16(sum)
				dx = uint16(uint32(dx) + uint32(bx) + (sum >> 16))
				binary.LittleEndian.PutUint16(buf[i:i+2], w^ax)
				carry := ax & 1
				ax = (ax >> 1) | (carry << 15)
				if carry != 0 {
					ax = (ax >> 8) | (ax << 8)
				}
			}
			out.Write(buf)
			pos += chunk
			rem -= chunk
		}
		return out.Bytes(), uint32(bx) | (uint32(dx) << 16)
	}

	var body bytes.Buffer
	var numEntries uint32
	writeDir := func(name string) {
		var mh [32]byte
		mh[0] = 0x55
		mh[1] = byte(len(name))
		copy(mh[2:], name)
		body.Write(mh[:])
		numEntries++
	}
	var emit func(n *nestedTree)
	emit = func(n *nestedTree) {
		for _, f := range n.files {
			enc, csum := encodePAQStore(f.Data)
			var mh [32]byte
			mh[0] = 0x00 // Stored
			mh[1] = byte(len(f.RelPath))
			copy(mh[2:], f.RelPath)
			binary.LittleEndian.PutUint32(mh[14:18], uint32(len(f.Data)))
			binary.LittleEndian.PutUint32(mh[18:22], uint32(len(enc)))
			binary.LittleEndian.PutUint32(mh[22:26], csum)
			mh[26] = 0x20
			body.Write(mh[:])
			body.Write(enc)
			numEntries++
		}
		for _, dn := range sortedSubdirNames(n) {
			writeDir(dn)
			emit(n.dirs[dn])
			writeDir("..")
		}
	}
	emit(tree)

	var hdr [24]byte
	copy(hdr[:8], paqMagic[:])
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(24+body.Len()))
	binary.LittleEndian.PutUint32(hdr[20:24], numEntries)
	return append(hdr[:], body.Bytes()...)
}

func genPMANestedStore(files []PayloadFile) []byte {
	var out bytes.Buffer
	for _, f := range files {
		base := filepath.Base(f.RelPath)
		dir := filepath.ToSlash(filepath.Dir(f.RelPath))
		var extChain bytes.Buffer
		if dir != "." && dir != "" {
			// Extended header type 0x02 (directory with 0xFF separator + trailing 0xFF)
			dirPayload := strings.ReplaceAll(dir, "/", "\xff") + "\xff"
			extLen := uint16(1 + len(dirPayload) + 2)
			_ = binary.Write(&extChain, binary.LittleEndian, extLen)
			extChain.WriteByte(0x02)
			extChain.WriteString(dirPayload)
			_ = binary.Write(&extChain, binary.LittleEndian, uint16(0)) // next ext = 0
		} else {
			_ = binary.Write(&extChain, binary.LittleEndian, uint16(0))
		}
		// Level-1 header: base header (25 + len(base)) includes the first nextExtSize uint16.
		// hdr[2..7]="-pm0-", hdr[7..11]=packed+extSizeAfterFirst, hdr[11..15]=orig
		extBytes := extChain.Bytes()
		firstNext := binary.LittleEndian.Uint16(extBytes[:2])
		afterExt := extBytes[2:]

		hdr := make([]byte, 25+len(base))
		copy(hdr[0:5], "-pm0-")
		binary.LittleEndian.PutUint32(hdr[5:9], uint32(len(f.Data)+len(afterExt)))
		binary.LittleEndian.PutUint32(hdr[9:13], uint32(len(f.Data)))
		binary.LittleEndian.PutUint16(hdr[13:15], 0x6000)
		binary.LittleEndian.PutUint16(hdr[15:17], 0x2154)
		hdr[17] = 0x20
		hdr[18] = 1 // level 1
		hdr[19] = byte(len(base))
		copy(hdr[20:20+len(base)], base)
		binary.LittleEndian.PutUint16(hdr[20+len(base):22+len(base)], crc16.ChecksumARC(f.Data))
		hdr[22+len(base)] = 'M' // OS ID
		binary.LittleEndian.PutUint16(hdr[23+len(base):25+len(base)], firstNext)
		var sum byte
		for _, b := range hdr {
			sum += b
		}
		out.WriteByte(byte(len(hdr)))
		out.WriteByte(sum)
		out.Write(hdr)
		out.Write(afterExt)
		out.Write(f.Data)
	}
	out.WriteByte(0)
	return out.Bytes()
}

func genZOONestedStore(files []PayloadFile) []byte {
	const zooSig uint32 = 0xfdc4a7dc
	var out bytes.Buffer
	var ghdr [34]byte
	copy(ghdr[0:20], "ZOO 2.10 Archive.\x1a\x00\x00")
	binary.LittleEndian.PutUint32(ghdr[20:24], zooSig)
	binary.LittleEndian.PutUint32(ghdr[24:28], 34)
	binary.LittleEndian.PutUint32(ghdr[28:32], ^uint32(34)+1)
	ghdr[32], ghdr[33] = 2, 0
	out.Write(ghdr[:])

	for _, f := range files {
		base := filepath.Base(f.RelPath)
		dir := filepath.ToSlash(filepath.Dir(f.RelPath))
		if dir == "." {
			dir = ""
		}
		var varPart bytes.Buffer
		varPart.WriteByte(byte(len(base) + 1))
		if dir != "" {
			varPart.WriteByte(byte(len(dir) + 1))
		} else {
			varPart.WriteByte(0)
		}
		varPart.WriteString(base)
		varPart.WriteByte(0)
		if dir != "" {
			varPart.WriteString(dir)
			varPart.WriteByte(0)
		}
		vp := varPart.Bytes()

		hdrStart := out.Len()
		dataPos := uint32(hdrStart + 56 + len(vp))
		nextPos := dataPos + uint32(len(f.Data))

		var mhdr [56]byte
		binary.LittleEndian.PutUint32(mhdr[0:4], zooSig)
		mhdr[4] = 2 // type 2
		mhdr[5] = 0 // Store
		binary.LittleEndian.PutUint32(mhdr[6:10], nextPos)
		binary.LittleEndian.PutUint32(mhdr[10:14], dataPos)
		binary.LittleEndian.PutUint16(mhdr[14:16], 0x2154)
		binary.LittleEndian.PutUint16(mhdr[16:18], 0x6000)
		binary.LittleEndian.PutUint16(mhdr[18:20], crc16.ChecksumARC(f.Data))
		binary.LittleEndian.PutUint32(mhdr[20:24], uint32(len(f.Data)))
		binary.LittleEndian.PutUint32(mhdr[24:28], uint32(len(f.Data)))
		copy(mhdr[38:51], base)
		binary.LittleEndian.PutUint16(mhdr[51:53], uint16(len(vp)))
		mhdr[53] = 127 // unknown tz
		out.Write(mhdr[:])
		out.Write(vp)
		out.Write(f.Data)
	}
	// Trailer record (nextPos == 0)
	var trailer [51]byte
	binary.LittleEndian.PutUint32(trailer[0:4], zooSig)
	trailer[4] = 2
	out.Write(trailer[:])
	return out.Bytes()
}

func genKGBNested() ([]byte, []PayloadFile) {
	raw, _ := hex.DecodeString("4b47425f61726368202d300d0a323909524541444d452e5458540d0a323509535542412f414c5048412e5458540d0a323509535542412f53414d452e5458540d0a323909535542422f444545502f53414d452e5458540d0a1a0c00b4d4a76913c37e9f31168dce01a7e22f3e90ba77d2e434bbfa04ab24437b80ba1c5b2e8199bdf5f12cfedb9191bd2bfcf8953fd6")
	files := []PayloadFile{
		{RelPath: "README.TXT", Data: []byte("KGB nested root file payload\n")},
		{RelPath: "SUBA/ALPHA.TXT", Data: []byte("KGB nested alpha payload\n")},
		{RelPath: "SUBA/SAME.TXT", Data: []byte("KGB sibling same payload\n")},
		{RelPath: "SUBB/DEEP/SAME.TXT", Data: []byte("KGB deep nested same payload\n")},
	}
	return raw, files
}

func genSunBar(files []PayloadFile) []byte {
	setSum := func(blk []byte) {
		for i := 48; i < 56; i++ {
			blk[i] = ' '
		}
		var sum int
		for _, b := range blk {
			sum += int(b)
		}
		copy(blk[48:56], fmt.Sprintf("%06o\x00 ", sum))
	}
	var out bytes.Buffer
	var vhdr [512]byte
	copy(vhdr[0:8], "0000000\x00")
	copy(vhdr[24:36], "00000000000\x00")
	copy(vhdr[36:48], fmt.Sprintf("%011o\x00", 1700000000))
	vhdr[65] = 'V'
	copy(vhdr[67:71], "1\x00\x00\x00")
	vhdr[71] = '0'
	setSum(vhdr[:])
	out.Write(vhdr[:])

	for _, f := range files {
		var fhdr [512]byte
		copy(fhdr[0:8], " 100644\x00")
		copy(fhdr[8:16], "0001000\x00")
		copy(fhdr[16:24], "0001000\x00")
		copy(fhdr[24:36], fmt.Sprintf("%011o\x00", len(f.Data)))
		copy(fhdr[36:48], fmt.Sprintf("%011o\x00", 1700000000))
		fhdr[64] = '0'
		copy(fhdr[84:], f.RelPath+"\x00")
		setSum(fhdr[:])
		out.Write(fhdr[:])
		out.Write(f.Data)
		if rem := len(f.Data) % 512; rem != 0 {
			out.Write(make([]byte, 512-rem))
		}
	}
	out.Write(make([]byte, 512))
	return out.Bytes()
}

func genAomBar(files []PayloadFile, compress bool) []byte {
	enc16 := func(s string) []byte {
		u := utf16.Encode([]rune(s))
		b := make([]byte, len(u)*2)
		for i, c := range u {
			binary.LittleEndian.PutUint16(b[i*2:i*2+2], c)
		}
		return b
	}
	type rec struct {
		path   string
		uncomp []byte
		stored []byte
		off    int64
	}
	recs := make([]rec, len(files))
	var out bytes.Buffer
	out.Write(make([]byte, 296))
	for i, f := range files {
		stored := f.Data
		if compress {
			var z bytes.Buffer
			zw := zlib.NewWriter(&z)
			_, _ = zw.Write(f.Data)
			_ = zw.Close()
			var l33t bytes.Buffer
			l33t.WriteString("l33t")
			_ = binary.Write(&l33t, binary.LittleEndian, uint32(len(f.Data)))
			l33t.Write(z.Bytes())
			stored = l33t.Bytes()
		}
		recs[i] = rec{
			path:   strings.ReplaceAll(f.RelPath, "/", `\`),
			uncomp: f.Data,
			stored: stored,
			off:    int64(out.Len()),
		}
		out.Write(stored)
	}
	tableOff := int64(out.Len())
	root := enc16(`data\`)
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(root)/2))
	out.Write(root)
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(recs)))
	for _, r := range recs {
		p := enc16(r.path)
		_ = binary.Write(&out, binary.LittleEndian, r.off)
		_ = binary.Write(&out, binary.LittleEndian, int32(len(r.uncomp)))
		_ = binary.Write(&out, binary.LittleEndian, int32(len(r.stored)))
		_ = binary.Write(&out, binary.LittleEndian, int32(len(r.stored)))
		_ = binary.Write(&out, binary.LittleEndian, int32(len(p)/2))
		out.Write(p)
		if compress {
			_ = binary.Write(&out, binary.LittleEndian, uint32(1))
		} else {
			_ = binary.Write(&out, binary.LittleEndian, uint32(0))
		}
	}
	raw := out.Bytes()
	copy(raw[0:4], "ESPN")
	binary.LittleEndian.PutUint32(raw[4:8], 6)
	binary.LittleEndian.PutUint32(raw[8:12], 0x44332211)
	binary.LittleEndian.PutUint32(raw[280:284], uint32(len(recs)))
	binary.LittleEndian.PutUint64(raw[288:296], uint64(tableOff))
	return raw
}

func genXAR(files []PayloadFile) []byte {
	type dirNode struct {
		dirs  map[string]*dirNode
		files []struct {
			name   string
			off    int
			comp   int
			uncomp int
		}
	}
	newNode := func() *dirNode { return &dirNode{dirs: map[string]*dirNode{}} }
	root := newNode()
	var heap bytes.Buffer

	for _, f := range files {
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		_, _ = zw.Write(f.Data)
		_ = zw.Close()
		off := heap.Len()
		heap.Write(z.Bytes())

		parts := strings.Split(filepath.ToSlash(f.RelPath), "/")
		cur := root
		for _, d := range parts[:len(parts)-1] {
			if cur.dirs[d] == nil {
				cur.dirs[d] = newNode()
			}
			cur = cur.dirs[d]
		}
		cur.files = append(cur.files, struct {
			name   string
			off    int
			comp   int
			uncomp int
		}{parts[len(parts)-1], off, z.Len(), len(f.Data)})
	}

	var xmlBuf bytes.Buffer
	xmlBuf.WriteString(`<?xml version="1.0" encoding="UTF-8"?><xar><toc>`)
	id := 1
	var emit func(n *dirNode)
	emit = func(n *dirNode) {
		for _, fi := range n.files {
			fmt.Fprintf(&xmlBuf, `<file id="%d"><name>%s</name><type>file</type><data><length>%d</length><offset>%d</offset><size>%d</size><encoding style="application/x-gzip"/></data></file>`,
				id, fi.name, fi.comp, fi.off, fi.uncomp)
			id++
		}
		var dnames []string
		for k := range n.dirs {
			dnames = append(dnames, k)
		}
		sort.Strings(dnames)
		for _, dn := range dnames {
			fmt.Fprintf(&xmlBuf, `<file id="%d"><name>%s</name><type>directory</type>`, id, dn)
			id++
			emit(n.dirs[dn])
			xmlBuf.WriteString(`</file>`)
		}
	}
	emit(root)
	xmlBuf.WriteString(`</toc></xar>`)

	var tocZ bytes.Buffer
	zw := zlib.NewWriter(&tocZ)
	_, _ = zw.Write(xmlBuf.Bytes())
	_ = zw.Close()

	var out bytes.Buffer
	out.WriteString("xar!")
	_ = binary.Write(&out, binary.BigEndian, uint16(28))
	_ = binary.Write(&out, binary.BigEndian, uint16(1))
	_ = binary.Write(&out, binary.BigEndian, uint64(tocZ.Len()))
	_ = binary.Write(&out, binary.BigEndian, uint64(xmlBuf.Len()))
	_ = binary.Write(&out, binary.BigEndian, uint32(0))
	out.Write(tocZ.Bytes())
	out.Write(heap.Bytes())
	return out.Bytes()
}

func genBGA(files []PayloadFile) []byte {
	var out bytes.Buffer
	for _, f := range files {
		var gz bytes.Buffer
		gw := gzip.NewWriter(&gz)
		_, _ = gw.Write(f.Data)
		_ = gw.Close()
		dir := filepath.ToSlash(filepath.Dir(f.RelPath))
		if dir == "." {
			dir = ""
		} else {
			dir = strings.ReplaceAll(dir, "/", `\`) + `\`
		}
		base := filepath.Base(f.RelPath)
		var body bytes.Buffer
		body.WriteString("GZIP")
		_ = binary.Write(&body, binary.LittleEndian, uint32(gz.Len()))
		_ = binary.Write(&body, binary.LittleEndian, uint32(len(f.Data)))
		_ = binary.Write(&body, binary.LittleEndian, uint16(0x5821))
		_ = binary.Write(&body, binary.LittleEndian, uint16(0))
		body.WriteByte(0x20)
		body.WriteByte(0)
		_ = binary.Write(&body, binary.LittleEndian, uint16(0))
		_ = binary.Write(&body, binary.LittleEndian, uint16(len(dir)))
		_ = binary.Write(&body, binary.LittleEndian, uint16(len(base)))
		body.WriteString(dir)
		body.WriteString(base)
		var sum uint32
		for _, b := range body.Bytes() {
			sum += uint32(b)
		}
		_ = binary.Write(&out, binary.LittleEndian, sum)
		out.Write(body.Bytes())
		out.Write(gz.Bytes())
	}
	return out.Bytes()
}

func genNAR(files []PayloadFile) []byte {
	type node struct {
		dirs  map[string]*node
		files map[string][]byte
	}
	newNode := func() *node { return &node{dirs: map[string]*node{}, files: map[string][]byte{}} }
	root := newNode()
	for _, f := range files {
		parts := strings.Split(filepath.ToSlash(f.RelPath), "/")
		cur := root
		for _, d := range parts[:len(parts)-1] {
			if cur.dirs[d] == nil {
				cur.dirs[d] = newNode()
			}
			cur = cur.dirs[d]
		}
		cur.files[parts[len(parts)-1]] = f.Data
	}
	var b bytes.Buffer
	put := func(raw []byte) {
		_ = binary.Write(&b, binary.LittleEndian, uint64(len(raw)))
		b.Write(raw)
		if rem := len(raw) % 8; rem != 0 {
			b.Write(make([]byte, 8-rem))
		}
	}
	putS := func(s string) { put([]byte(s)) }
	var emit func(n *node)
	emit = func(n *node) {
		putS("(")
		putS("type")
		putS("directory")
		names := make([]string, 0, len(n.dirs)+len(n.files))
		for k := range n.dirs {
			names = append(names, k)
		}
		for k := range n.files {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			putS("entry")
			putS("(")
			putS("name")
			putS(name)
			putS("node")
			if sub, ok := n.dirs[name]; ok {
				emit(sub)
			} else {
				putS("(")
				putS("type")
				putS("regular")
				putS("contents")
				put(n.files[name])
				putS(")")
			}
			putS(")")
		}
		putS(")")
	}
	putS("nix-archive-1")
	emit(root)
	return b.Bytes()
}

func genSiva(files []PayloadFile) []byte {
	var blk bytes.Buffer
	type meta struct {
		name string
		off  uint64
		size uint64
		crc  uint32
	}
	var metas []meta
	for _, f := range files {
		off := uint64(blk.Len())
		blk.Write(f.Data)
		metas = append(metas, meta{
			name: filepath.ToSlash(f.RelPath),
			off:  off,
			size: uint64(len(f.Data)),
			crc:  crc32.ChecksumIEEE(f.Data),
		})
	}
	var idx bytes.Buffer
	idx.WriteString("IBA\x01")
	for _, m := range metas {
		_ = binary.Write(&idx, binary.BigEndian, uint32(len(m.name)))
		idx.WriteString(m.name)
		_ = binary.Write(&idx, binary.BigEndian, uint32(0o644))
		_ = binary.Write(&idx, binary.BigEndian, int64(1700000000_000000000))
		_ = binary.Write(&idx, binary.BigEndian, m.off)
		_ = binary.Write(&idx, binary.BigEndian, m.size)
		_ = binary.Write(&idx, binary.BigEndian, m.crc)
		_ = binary.Write(&idx, binary.BigEndian, uint32(0))
	}
	idxSize := uint64(idx.Len() + 24)
	blkSize := uint64(blk.Len()) + idxSize
	blk.Write(idx.Bytes())
	_ = binary.Write(&blk, binary.BigEndian, uint32(len(metas)))
	_ = binary.Write(&blk, binary.BigEndian, idxSize)
	_ = binary.Write(&blk, binary.BigEndian, blkSize)
	_ = binary.Write(&blk, binary.BigEndian, crc32.ChecksumIEEE(idx.Bytes()))
	return blk.Bytes()
}

func genQFC(files []PayloadFile, extended bool) []byte {
	var b bytes.Buffer
	if extended {
		b.WriteString("QF\x1a")
	} else {
		b.WriteString("\x1aQF")
	}
	for _, f := range files {
		dosPath := strings.ReplaceAll(f.RelPath, "/", `\`)
		b.WriteByte(0x1a)
		if extended {
			_ = binary.Write(&b, binary.LittleEndian, crc32.ChecksumIEEE(f.Data))
			_ = binary.Write(&b, binary.LittleEndian, uint32(0x58210000))
			sz := uint32(len(f.Data))
			sb := 1
			if sz >= 0x1000000 {
				sb = 4
			} else if sz >= 0x10000 {
				sb = 3
			} else if sz >= 0x100 {
				sb = 2
			}
			b.WriteByte(0x20 | byte((sb-1)<<6))
			for i := 0; i < sb; i++ {
				b.WriteByte(byte(sz >> uint(8*i)))
			}
			b.WriteByte(byte(len(dosPath)))
			b.WriteString(dosPath)
			b.Write(f.Data)
		} else {
			sz := uint32(len(f.Data))
			b.WriteByte(byte(sz))
			b.WriteByte(byte(sz >> 8))
			b.WriteByte(byte(sz >> 16))
			_ = binary.Write(&b, binary.LittleEndian, uint32(0x58210000))
			b.WriteByte(0x20)
			b.WriteByte(byte(len(dosPath)))
			b.WriteString(dosPath)
			b.Write(f.Data)
		}
	}
	return b.Bytes()
}

func genHMM(files []PayloadFile) []byte {
	sorted := append([]PayloadFile(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].RelPath < sorted[j].RelPath })
	var dir bytes.Buffer
	var prev string
	offPos := make([]int, len(sorted))
	for i, f := range sorted {
		name := strings.ReplaceAll(f.RelPath, "/", `\`)
		reuse := 0
		for reuse < len(prev) && reuse < len(name) && prev[reuse] == name[reuse] {
			reuse++
		}
		dir.WriteByte(byte(len(name)))
		dir.WriteByte(byte(reuse))
		dir.WriteString(name[reuse:])
		offPos[i] = dir.Len()
		_ = binary.Write(&dir, binary.LittleEndian, uint32(0))
		_ = binary.Write(&dir, binary.LittleEndian, uint32(len(f.Data)))
		prev = name
	}
	dirBytes := dir.Bytes()
	curOff := uint32(40 + len(dirBytes))
	for i, f := range sorted {
		binary.LittleEndian.PutUint32(dirBytes[offPos[i]:offPos[i]+4], curOff)
		curOff += uint32(len(f.Data))
	}
	var out bytes.Buffer
	out.WriteString("HMMSYS PackFile\n")
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x1a))
	out.Write(make([]byte, 12))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(sorted)))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(dirBytes)))
	out.Write(dirBytes)
	for _, f := range sorted {
		out.Write(f.Data)
	}
	return out.Bytes()
}

func genTPAC(files []PayloadFile) ([]byte, []PayloadFile) {
	var b bytes.Buffer
	b.Write([]byte{4, 'T', 'P', 'A', 'C', 3, '1', '.', '7'})
	var exp []PayloadFile
	for _, f := range files {
		base := strings.ToUpper(filepath.Base(f.RelPath))
		if len(base) > 12 {
			base = base[:12]
		}
		var nb [12]byte
		copy(nb[:], base)
		b.WriteByte(byte(len(base)))
		b.Write(nb[:])
		_ = binary.Write(&b, binary.LittleEndian, int32(len(f.Data)))
		b.Write(f.Data)
		exp = append(exp, PayloadFile{RelPath: base, Data: f.Data})
	}
	return b.Bytes(), exp
}

func genC64LBR(files []PayloadFile) ([]byte, []PayloadFile) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "DWB %d \r", len(files))
	var exp []PayloadFile
	for _, f := range files {
		base := strings.ToUpper(filepath.Base(f.RelPath))
		if len(base) > 16 {
			base = base[:16]
		}
		fmt.Fprintf(&b, "%s\rP\r %d \r", base, len(f.Data))
		exp = append(exp, PayloadFile{RelPath: base, Data: f.Data})
	}
	for _, f := range files {
		b.Write(f.Data)
	}
	return b.Bytes(), exp
}

func genWARC(files []PayloadFile) ([]byte, []PayloadFile) {
	var b bytes.Buffer
	var exp []PayloadFile
	for i, f := range files {
		base := strings.ToLower(filepath.Base(f.RelPath))
		fmt.Fprintf(&b, "WARC/1.0\r\nWARC-Type: resource\r\nWARC-Target-URI: https://example.org/%s\r\nWARC-Date: 2025-01-02T03:04:05Z\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n",
			base, len(f.Data))
		b.Write(f.Data)
		b.WriteString("\r\n\r\n")
		expName := fmt.Sprintf("%04d_resource_example.org_%s", i+1, base)
		exp = append(exp, PayloadFile{RelPath: expName, Data: f.Data})
	}
	return b.Bytes(), exp
}
