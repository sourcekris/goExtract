package zet

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	zetChunkHeaderMin = 6

	zetTypeArchive = 0xDD
	zetTypeEOF     = 0xDE
	zetTypeVolume  = 0xE0
	zetTypeData    = 0xE1
	zetTypeFile    = 0xE2
	zetTypeSolid   = 0xE3

	zetMethodStore = 0
	zetMethodLZ    = 1

	zetLitSyms  = 286 // 0x11E: 0..255 literals + 256..284 lengths (+285 unused)
	zetDistSyms = 16
	zetMetaSyms = 20
	zetWinSize  = 65536
)

var (
	zetMagic = [2]byte{'O', 'Z'}

	// Tables initialized by ZET.EXE @ 0x716D..0x72B7 and DS:0x1420..0x145E.
	zetOrderMeta = [zetMetaSyms]int{
		17, 18, 19, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15, 16,
	}
	zetRepeatExt  = [3]int{2, 5, 8}
	zetRepeatBase = [3]int{2, 6, 38}

	zetLenExt = [29]int{
		0, 0, 0, 0, 0, 0, 0, 0,
		1, 1, 1, 1,
		2, 2, 2, 2,
		3, 3, 3, 3,
		4, 4, 4, 4,
		5, 5, 5, 5,
		0,
	}
	zetLenBase = [29]int{
		0, 1, 2, 3, 4, 5, 6, 7,
		8, 10, 12, 14,
		16, 20, 24, 28,
		32, 40, 48, 56,
		64, 80, 96, 112,
		128, 160, 192, 224,
		255,
	}
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for ZET v0.10 (.zet) archives,
// supporting both non-solid (per-file 0xE2 + 0xE1) and solid-group
// (0xE3 + shared 0xE1 blocks + 0xE2 list) layouts, Store (method 0), and
// ZET's 64 KiB LZ77 + canonical Huffman codec (method 1) with chunk CRC-16
// and file IEEE CRC-32 verification.
type Format struct{}

func (f *Format) ID() string           { return "zet" }
func (f *Format) Name() string         { return "ZET Archive (OZ)" }
func (f *Format) Extensions() []string { return []string{"zet"} }
func (f *Format) Headerless() bool     { return false }

type zetDataBlock struct {
	method   byte
	compSize uint16
	origSize uint16
	dataOff  int64
}

type zetFileEntry struct {
	name      string
	origSize  uint32
	compSize  uint32
	modTime   time.Time
	attr      uint16
	crc32     uint32
	groupIdx  int // index into archive.groups
	groupOff  int64
	methodStr string
}

type zetGroup struct {
	blocks []zetDataBlock
	files  []int // indices into archive.files
}

type parsedZET struct {
	version uint16
	files   []zetFileEntry
	groups  []zetGroup
}

func checkChunkCRC(hdr []byte) bool {
	if len(hdr) < zetChunkHeaderMin {
		return false
	}
	want := binary.LittleEndian.Uint16(hdr[4:6])
	return archiveutil.CRC16HoleIEEE(hdr, 4) == want
}

func parseFileChunk(hdr []byte) (zetFileEntry, uint16, error) {
	if len(hdr) < 29 {
		return zetFileEntry{}, 0, fmt.Errorf("zet: file header too short (%d bytes)", len(hdr))
	}
	compSize := binary.LittleEndian.Uint32(hdr[6:10])
	blockCount := binary.LittleEndian.Uint16(hdr[10:12])
	wantCRC := binary.LittleEndian.Uint32(hdr[12:16])
	dosDate := binary.LittleEndian.Uint16(hdr[18:20])
	dosTime := binary.LittleEndian.Uint16(hdr[20:22])
	attr := binary.LittleEndian.Uint16(hdr[22:24])
	origSize := binary.LittleEndian.Uint32(hdr[24:28])

	rawName := hdr[28:]
	if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
		rawName = rawName[:nul]
	}
	name := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(string(rawName)), "\\", "/"), "/")
	if name == "" {
		return zetFileEntry{}, 0, fmt.Errorf("zet: empty filename in file chunk")
	}

	return zetFileEntry{
		name:     name,
		origSize: origSize,
		compSize: compSize,
		modTime:  archtime.FromDOSParts(dosDate, dosTime),
		attr:     attr,
		crc32:    wantCRC,
	}, blockCount, nil
}

func parseZET(r io.ReaderAt, size int64) (*parsedZET, error) {
	if size < zetChunkHeaderMin+zetChunkHeaderMin {
		return nil, fmt.Errorf("zet: archive too small (%d bytes)", size)
	}

	readChunk := func(off int64) (byte, []byte, int64, error) {
		if off+zetChunkHeaderMin > size {
			return 0, nil, off, fmt.Errorf("zet: truncated chunk header at offset %d", off)
		}
		var lead [zetChunkHeaderMin]byte
		if _, err := r.ReadAt(lead[:], off); err != nil {
			return 0, nil, off, err
		}
		if lead[0] != zetMagic[0] || lead[1] != zetMagic[1] {
			return 0, nil, off, fmt.Errorf("zet: invalid chunk magic at offset %d", off)
		}
		typ := lead[2]
		hlen := int(lead[3])
		if hlen < zetChunkHeaderMin || off+int64(hlen) > size {
			return 0, nil, off, fmt.Errorf("zet: invalid chunk length %d at offset %d", hlen, off)
		}
		hdr := make([]byte, hlen)
		if _, err := r.ReadAt(hdr, off); err != nil {
			return 0, nil, off, err
		}
		if !checkChunkCRC(hdr) {
			return 0, nil, off, fmt.Errorf("zet: chunk 0x%02X CRC mismatch at offset %d", typ, off)
		}
		return typ, hdr, off + int64(hlen), nil
	}

	typ, hdr, off, err := readChunk(0)
	if err != nil {
		return nil, err
	}
	if typ != zetTypeArchive || len(hdr) < 12 {
		return nil, fmt.Errorf("zet: missing archive header chunk (got 0x%02X)", typ)
	}
	arc := &parsedZET{
		version: binary.LittleEndian.Uint16(hdr[10:12]),
	}

	parseDirChunk := func(chdr []byte) string {
		if len(chdr) <= 10 {
			return ""
		}
		raw := chdr[10:]
		if nul := bytes.IndexByte(raw, 0); nul >= 0 {
			raw = raw[:nul]
		}
		d := strings.TrimSpace(string(raw))
		if len(d) >= 2 && d[1] == ':' {
			d = d[2:]
		}
		d = strings.ReplaceAll(d, "\\", "/")
		return strings.Trim(d, "/")
	}

	curDir := ""
	applyDir := func(name string) string {
		if curDir != "" && !strings.Contains(name, "/") {
			return curDir + "/" + name
		}
		return name
	}

	sawEOF := false
	for off < size {
		typ, hdr, nextOff, err := readChunk(off)
		if err != nil {
			return nil, err
		}
		off = nextOff

		switch typ {
		case zetTypeVolume:
			// Directory marker (0xE0) sets the current directory context for
			// subsequent file entries (both standalone and solid-group members).
			curDir = parseDirChunk(hdr)

		case zetTypeEOF:
			sawEOF = true
			return arc, nil

		case zetTypeSolid:
			// Solid group: uint16 fileCount, followed by one or more 0xE1 data blocks,
			// followed by fileCount 0xE2 file entries.
			if len(hdr) < 8 {
				return nil, fmt.Errorf("zet: truncated solid group header")
			}
			fileCount := int(binary.LittleEndian.Uint16(hdr[6:8]))
			grpIdx := len(arc.groups)
			var grp zetGroup

			// Read all consecutive 0xE1 data blocks belonging to this solid group.
			for off < size {
				var peek [3]byte
				if _, err := r.ReadAt(peek[:], off); err != nil {
					return nil, err
				}
				if peek[0] != zetMagic[0] || peek[1] != zetMagic[1] || peek[2] != zetTypeData {
					break
				}
				_, dhdr, dOff, err := readChunk(off)
				if err != nil {
					return nil, err
				}
				if len(dhdr) < 12 {
					return nil, fmt.Errorf("zet: truncated data block header")
				}
				meth := dhdr[6]
				compSz := binary.LittleEndian.Uint16(dhdr[8:10])
				origSz := binary.LittleEndian.Uint16(dhdr[10:12])
				if dOff+int64(compSz) > size {
					return nil, fmt.Errorf("zet: data block exceeds archive bounds")
				}
				grp.blocks = append(grp.blocks, zetDataBlock{
					method:   meth,
					compSize: compSz,
					origSize: origSz,
					dataOff:  dOff,
				})
				off = dOff + int64(compSz)
			}

			methodStr := "Store"
			for _, b := range grp.blocks {
				if b.method != zetMethodStore {
					methodStr = fmt.Sprintf("ZET-M%d (solid)", b.method)
					break
				}
			}

			var solidOff int64
			for i := 0; i < fileCount; {
				ftyp, fhdr, fNext, err := readChunk(off)
				if err != nil {
					return nil, err
				}
				off = fNext
				if ftyp == zetTypeVolume {
					curDir = parseDirChunk(fhdr)
					continue
				}
				if ftyp != zetTypeFile {
					return nil, fmt.Errorf("zet: expected file chunk 0xE2 in solid group, got 0x%02X", ftyp)
				}
				fe, _, err := parseFileChunk(fhdr)
				if err != nil {
					return nil, err
				}
				fe.name = applyDir(fe.name)
				fe.groupIdx = grpIdx
				fe.groupOff = solidOff
				fe.methodStr = methodStr
				solidOff += int64(fe.origSize)

				fIdx := len(arc.files)
				arc.files = append(arc.files, fe)
				grp.files = append(grp.files, fIdx)
				i++
			}
			arc.groups = append(arc.groups, grp)

		case zetTypeFile:
			// Non-solid file: 0xE2 followed by blockCount 0xE1 data blocks.
			fe, blockCount, err := parseFileChunk(hdr)
			if err != nil {
				return nil, err
			}
			fe.name = applyDir(fe.name)
			grpIdx := len(arc.groups)
			var grp zetGroup
			for i := 0; i < int(blockCount); i++ {
				dtyp, dhdr, dOff, err := readChunk(off)
				if err != nil {
					return nil, err
				}
				if dtyp != zetTypeData || len(dhdr) < 12 {
					return nil, fmt.Errorf("zet: expected data block 0xE1, got 0x%02X", dtyp)
				}
				meth := dhdr[6]
				compSz := binary.LittleEndian.Uint16(dhdr[8:10])
				origSz := binary.LittleEndian.Uint16(dhdr[10:12])
				if dOff+int64(compSz) > size {
					return nil, fmt.Errorf("zet: data block exceeds archive bounds")
				}
				grp.blocks = append(grp.blocks, zetDataBlock{
					method:   meth,
					compSize: compSz,
					origSize: origSz,
					dataOff:  dOff,
				})
				off = dOff + int64(compSz)
			}
			fe.groupIdx = grpIdx
			fe.groupOff = 0
			fe.methodStr = "Store"
			for _, b := range grp.blocks {
				if b.method != zetMethodStore {
					fe.methodStr = fmt.Sprintf("ZET-M%d", b.method)
					break
				}
			}
			fIdx := len(arc.files)
			arc.files = append(arc.files, fe)
			grp.files = append(grp.files, fIdx)
			arc.groups = append(arc.groups, grp)

		default:
			// Unknown metadata chunk (already CRC-verified); skip safely.
		}
	}

	if !sawEOF {
		return nil, fmt.Errorf("zet: missing EOF chunk (0xDE)")
	}
	return arc, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < zetChunkHeaderMin*2 {
		return format.ProbeResult{}
	}
	var head [4]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if head[0] != zetMagic[0] || head[1] != zetMagic[1] || head[2] != zetTypeArchive {
		return format.ProbeResult{}
	}
	arc, err := parseZET(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("ZET v%d.%02d", arc.version/100, arc.version%100),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseZET(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(arc.files))
	for _, fe := range arc.files {
		out = append(out, format.Entry{
			Name:           fe.name,
			Size:           int64(fe.origSize),
			CompressedSize: int64(fe.compSize),
			ModTime:        fe.modTime,
			Method:         fe.methodStr,
			CRC:            fe.crc32,
			HasCRC:         true,
			IsDir:          (fe.attr&0x10) != 0 && fe.origSize == 0,
		})
	}
	return out, nil
}

// zetTree is a standard canonical MSB-first Huffman decoder (ZET.EXE @ 0x5F6C).
type zetTree struct {
	maxBits   int
	count     [17]int
	minCode   [17]int
	maxCode   [17]int
	valOffset [17]int
	symbols   []int
}

func buildZETTree(lengths []int) (*zetTree, error) {
	t := &zetTree{}
	total := 0
	for _, l := range lengths {
		if l < 0 || l > 16 {
			return nil, fmt.Errorf("zet: invalid Huffman code length %d", l)
		}
		if l > 0 {
			t.count[l]++
			if l > t.maxBits {
				t.maxBits = l
			}
			total++
		}
	}
	if total == 0 {
		return t, nil
	}
	t.symbols = make([]int, total)
	var offs [17]int
	idx := 0
	code := 0
	for bits := 1; bits <= t.maxBits; bits++ {
		t.minCode[bits] = code
		t.maxCode[bits] = code + t.count[bits] - 1
		t.valOffset[bits] = idx - code
		offs[bits] = idx
		idx += t.count[bits]
		code = (code + t.count[bits]) << 1
	}
	for sym, l := range lengths {
		if l > 0 {
			t.symbols[offs[l]] = sym
			offs[l]++
		}
	}
	return t, nil
}

func (t *zetTree) decode(br *bitreader.MSBReader) (int, error) {
	if t.maxBits == 0 {
		return 0, errors.New("zet: decode from empty Huffman tree")
	}
	code := 0
	for bits := 1; bits <= t.maxBits; bits++ {
		b, err := br.ReadBit()
		if err != nil {
			return 0, err
		}
		code = (code << 1) | int(b)
		if t.count[bits] > 0 && code <= t.maxCode[bits] {
			return t.symbols[code+t.valOffset[bits]], nil
		}
	}
	return 0, errors.New("zet: invalid Huffman code")
}

func readZETCodeLens(br *bitreader.MSBReader, maxSyms int, order []int) ([]int, error) {
	nRaw, err := br.ReadBits(5)
	if err != nil {
		return nil, err
	}
	n := int(nRaw)
	if n >= maxSyms {
		return nil, fmt.Errorf("zet: code-length count %d >= %d", n, maxSyms)
	}
	lens := make([]int, maxSyms)
	for i := 0; i <= n; i++ {
		v, err := br.ReadBits(4)
		if err != nil {
			return nil, err
		}
		lens[order[i]] = int(v)
	}
	return lens, nil
}

func decodeZETGroup(r io.ReaderAt, grp zetGroup) ([]byte, error) {
	var totalOrig int64
	for _, b := range grp.blocks {
		totalOrig += int64(b.origSize)
	}
	initCap, err := archiveutil.CheckOutputSize(totalOrig, 0)
	if err != nil {
		return nil, fmt.Errorf("zet: %w", err)
	}
	out := make([]byte, 0, initCap)
	var win [zetWinSize]byte
	var winPos uint16

	orderDist := make([]int, zetDistSyms)
	for i := range orderDist {
		orderDist[i] = i
	}

	for bi, blk := range grp.blocks {
		raw := make([]byte, blk.compSize)
		if blk.compSize > 0 {
			if _, err := r.ReadAt(raw, blk.dataOff); err != nil {
				return nil, fmt.Errorf("zet: read block %d: %w", bi, err)
			}
		}

		if blk.method == zetMethodStore || blk.origSize == 0 {
			if blk.method == zetMethodStore && blk.compSize != blk.origSize {
				return nil, fmt.Errorf("zet: stored block %d size mismatch (%d != %d)", bi, blk.compSize, blk.origSize)
			}
			for _, b := range raw {
				win[winPos] = b
				winPos++
			}
			out = append(out, raw...)
			continue
		}

		if blk.method != zetMethodLZ {
			return nil, fmt.Errorf("zet: unsupported compression method %d in block %d", blk.method, bi)
		}
		if len(raw) < 2 {
			return nil, fmt.Errorf("zet: compressed block %d too short", bi)
		}
		treeLen := int(binary.LittleEndian.Uint16(raw[0:2]))
		if treeLen < 2 || treeLen > len(raw) {
			return nil, fmt.Errorf("zet: invalid tree header length %d in block %d", treeLen, bi)
		}

		// 1. Parse Huffman trees from raw[2:treeLen].
		tbr := bitreader.NewMSB(bytes.NewReader(raw[2:treeLen]))
		metaLens, err := readZETCodeLens(tbr, zetMetaSyms, zetOrderMeta[:])
		if err != nil {
			return nil, fmt.Errorf("zet: block %d meta tree: %w", bi, err)
		}
		metaTree, err := buildZETTree(metaLens)
		if err != nil {
			return nil, fmt.Errorf("zet: block %d build meta tree: %w", bi, err)
		}

		litLens := make([]int, zetLitSyms)
		prevLen := 0
		for i := 0; i < zetLitSyms; {
			sym, err := metaTree.decode(tbr)
			if err != nil {
				return nil, fmt.Errorf("zet: block %d lit lengths: %w", bi, err)
			}
			if sym < 17 {
				litLens[i] = sym
				prevLen = sym
				i++
			} else {
				rIdx := sym - 17
				if rIdx >= len(zetRepeatExt) {
					return nil, fmt.Errorf("zet: invalid repeat symbol %d", sym)
				}
				ext, err := tbr.ReadBits(zetRepeatExt[rIdx])
				if err != nil {
					return nil, err
				}
				rep := int(ext) + zetRepeatBase[rIdx]
				if i+rep > zetLitSyms {
					return nil, errors.New("zet: literal length table overflow")
				}
				for k := 0; k < rep; k++ {
					litLens[i] = prevLen
					i++
				}
			}
		}
		litTree, err := buildZETTree(litLens)
		if err != nil {
			return nil, fmt.Errorf("zet: block %d build lit tree: %w", bi, err)
		}

		distLens, err := readZETCodeLens(tbr, zetDistSyms, orderDist)
		if err != nil {
			return nil, fmt.Errorf("zet: block %d dist tree: %w", bi, err)
		}
		distTree, err := buildZETTree(distLens)
		if err != nil {
			return nil, fmt.Errorf("zet: block %d build dist tree: %w", bi, err)
		}

		// 2. Decode LZ77 tokens from raw[treeLen:] into persistent 64 KiB ring buffer.
		dbr := bitreader.NewMSB(bytes.NewReader(raw[treeLen:]))
		rem := int(blk.origSize)
		for rem > 0 {
			sym, err := litTree.decode(dbr)
			if err != nil {
				return nil, fmt.Errorf("zet: block %d decode lit: %w", bi, err)
			}
			if sym < 256 {
				b := byte(sym)
				win[winPos] = b
				winPos++
				out = append(out, b)
				rem--
				continue
			}

			lIdx := sym - 256
			if lIdx >= len(zetLenBase) {
				return nil, fmt.Errorf("zet: block %d invalid length symbol %d", bi, sym)
			}
			matchLen := zetLenBase[lIdx] + 3
			if zetLenExt[lIdx] > 0 {
				ext, err := dbr.ReadBits(zetLenExt[lIdx])
				if err != nil {
					return nil, err
				}
				matchLen += int(ext)
			}
			if matchLen > rem {
				return nil, fmt.Errorf("zet: block %d match length %d exceeds remaining %d", bi, matchLen, rem)
			}

			dSym, err := distTree.decode(dbr)
			if err != nil {
				return nil, fmt.Errorf("zet: block %d decode dist: %w", bi, err)
			}
			dist := uint16(1 << uint(dSym))
			if dSym > 0 {
				ext, err := dbr.ReadBits(dSym)
				if err != nil {
					return nil, err
				}
				dist += uint16(ext)
			}

			srcPos := winPos - dist
			for k := 0; k < matchLen; k++ {
				b := win[srcPos]
				srcPos++
				win[winPos] = b
				winPos++
				out = append(out, b)
			}
			rem -= matchLen
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	arc, err := parseZET(r, size)
	if err != nil {
		return err
	}

	for _, grp := range arc.groups {
		plain, err := decodeZETGroup(r, grp)
		if err != nil {
			return err
		}
		for _, fIdx := range grp.files {
			fe := arc.files[fIdx]
			isDir := (fe.attr&0x10) != 0 && fe.origSize == 0
			entry := format.Entry{
				Name:           fe.name,
				Size:           int64(fe.origSize),
				CompressedSize: int64(fe.compSize),
				ModTime:        fe.modTime,
				Method:         fe.methodStr,
				CRC:            fe.crc32,
				HasCRC:         true,
				IsDir:          isDir,
			}
			if isDir {
				if err := sink.WriteEntry(entry, nil); err != nil {
					return err
				}
				continue
			}

			end := fe.groupOff + int64(fe.origSize)
			if end > int64(len(plain)) {
				return fmt.Errorf("zet: file %q exceeds decoded solid stream (%d > %d)", fe.name, end, len(plain))
			}
			fileData := plain[fe.groupOff:end]
			if gotCRC := crc32.ChecksumIEEE(fileData); gotCRC != fe.crc32 {
				return fmt.Errorf("zet: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", fe.name, gotCRC, fe.crc32)
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(fileData)); err != nil {
				return err
			}
		}
	}
	return nil
}
