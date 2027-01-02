// Package lhwarp implements extraction for Amiga LhWarp (.lhw) compressed
// floppy disk archives (revisions 1.0–1.3) supporting Freeze (LZHUF), Stored,
// Vaporize (14-bit Unix LZW), and Squeeze (ARC Huffman + RLE90) cylinders.
package lhwarp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/codec/rle90"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	methodFreeze   = 0
	methodStored   = 1
	methodVaporize = 7
	methodSqueeze  = 10

	sectorsPerCyl = 22
	sectorSize    = 512
	labelSize     = 16
	blockWithLbl  = sectorSize + labelSize           // 528
	maxCylData    = sectorsPerCyl * blockWithLbl     // 11616
	rawCylBytes   = sectorsPerCyl * sectorSize       // 11264
	totalCyls     = 80
	diskBytes     = totalCyls * rawCylBytes // 901120
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Amiga LhWarp (.lhw) disk images.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "lhwarp" }
func (f *Format) Name() string         { return "Amiga LhWarp Disk Image" }
func (f *Format) Extensions() []string { return []string{"lhw"} }
func (f *Format) Headerless() bool     { return false }

type cylEntry struct {
	cyl      int
	method   uint8
	oldMode  bool
	mask     uint32
	dataSize uint32
	crSize   uint32
	checksum uint32
	dataOff  int64
}

type archive struct {
	rev1      uint8
	rev2      uint8
	lowCyl    int
	highCyl   int
	textOff   int64
	textRaw   uint32
	textCr    uint32
	cylinders []cylEntry
}

func isValidMethod(m uint8) bool {
	return m == methodFreeze || m == methodStored || m == methodVaporize || m == methodSqueeze
}

func parseArchive(r io.ReaderAt, size int64) (*archive, error) {
	if size < 28 {
		return nil, fmt.Errorf("lhwarp: file too short")
	}
	var head [20]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	ver := head[0]
	rev1 := head[1]
	rev2 := head[2]
	if ver != 1 || rev1 > 3 || rev2 > 9 || head[3] != 0 || rev1+rev2 == 0 {
		return nil, fmt.Errorf("lhwarp: invalid version header")
	}
	lowCyl := int(binary.BigEndian.Uint16(head[4:6]))
	highCyl := int(binary.BigEndian.Uint16(head[6:8]))
	if lowCyl > highCyl || highCyl >= totalCyls {
		return nil, fmt.Errorf("lhwarp: invalid cylinder range %d..%d", lowCyl, highCyl)
	}
	textRaw := binary.BigEndian.Uint32(head[8:12])
	textCr := binary.BigEndian.Uint32(head[12:16])
	if textRaw > 1<<20 || textCr > textRaw {
		return nil, fmt.Errorf("lhwarp: invalid text header sizes")
	}

	hdrLen := int64(16)
	if rev1 >= 3 {
		hdrLen = 20
		fileSize := int64(binary.BigEndian.Uint32(head[16:20]))
		if fileSize != 0 && fileSize != size {
			return nil, fmt.Errorf("lhwarp: header filesize %d != actual %d", fileSize, size)
		}
	}
	if hdrLen+int64(textCr) > size {
		return nil, fmt.Errorf("lhwarp: compressed text exceeds file")
	}
	return parseArchiveExact(r, size, rev1, rev2, lowCyl, highCyl, hdrLen, textRaw, textCr)
}

func parseArchiveExact(r io.ReaderAt, size int64, rev1, rev2 uint8, lowCyl, highCyl int, hdrLen int64, textRaw, textCr uint32) (*archive, error) {
	oldMode := rev1 == 0
	entryLen := int64(20)
	if oldMode {
		entryLen = 16
	}
	pos := hdrLen + int64(textCr)
	cyls := make([]cylEntry, 0, highCyl-lowCyl+1)
	var eh [20]byte
	for c := lowCyl; c <= highCyl; c++ {
		if pos+entryLen > size {
			return nil, fmt.Errorf("lhwarp: truncated cylinder %d header", c)
		}
		if _, err := r.ReadAt(eh[:entryLen], pos); err != nil {
			return nil, err
		}
		pos += entryLen

		var ce cylEntry
		ce.cyl = c
		ce.oldMode = oldMode
		if oldMode {
			ce.method = methodFreeze
			ce.mask = (1 << sectorsPerCyl) - 1
			ce.dataSize = binary.BigEndian.Uint32(eh[4:8])
			ce.crSize = binary.BigEndian.Uint32(eh[8:12])
			ce.checksum = binary.BigEndian.Uint32(eh[12:16])
		} else {
			ce.method = eh[0]
			if !isValidMethod(ce.method) {
				return nil, fmt.Errorf("lhwarp: invalid method %d at cyl %d", ce.method, c)
			}
			ce.mask = uint32(eh[4]) | (uint32(eh[5]) << 8) | (uint32(eh[6]) << 16)
			if (ce.mask &^ ((1 << sectorsPerCyl) - 1)) != 0 {
				return nil, fmt.Errorf("lhwarp: invalid sector mask 0x%x at cyl %d", ce.mask, c)
			}
			ce.dataSize = binary.BigEndian.Uint32(eh[8:12])
			ce.crSize = binary.BigEndian.Uint32(eh[12:16])
			ce.checksum = binary.BigEndian.Uint32(eh[16:20])
		}
		if ce.dataSize > maxCylData {
			return nil, fmt.Errorf("lhwarp: dataSize %d exceeds max %d at cyl %d", ce.dataSize, maxCylData, c)
		}
		if pos+int64(ce.crSize) > size {
			return nil, fmt.Errorf("lhwarp: cylinder %d payload exceeds file", c)
		}
		ce.dataOff = pos
		pos += int64(ce.crSize)
		cyls = append(cyls, ce)
	}
	if size-pos > 4 {
		return nil, fmt.Errorf("lhwarp: %d unexpected trailing bytes", size-pos)
	}
	return &archive{
		rev1:      rev1,
		rev2:      rev2,
		lowCyl:    lowCyl,
		highCyl:   highCyl,
		textOff:   hdrLen,
		textRaw:   textRaw,
		textCr:    textCr,
		cylinders: cyls,
	}, nil
}

func decodeARCSqueeze(r io.Reader) ([]byte, error) {
	br := bitreader.NewLSB(r)
	nNodesRaw, err := br.ReadBits(16)
	if err != nil {
		return nil, err
	}
	numNodes := int(int16(nNodesRaw))
	if numNodes < 0 || numNodes >= 257 {
		return nil, fmt.Errorf("lhwarp: invalid squeeze node count %d", numNodes)
	}
	nodes := make([][2]int16, numNodes)
	for i := 0; i < numNodes; i++ {
		l, err := br.ReadBits(16)
		if err != nil {
			return nil, err
		}
		ri, err := br.ReadBits(16)
		if err != nil {
			return nil, err
		}
		nodes[i][0] = int16(l)
		nodes[i][1] = int16(ri)
	}
	if numNodes == 0 {
		return nil, nil
	}
	var out bytes.Buffer
	for {
		idx := 0
		for idx >= 0 {
			if idx >= numNodes {
				return nil, fmt.Errorf("lhwarp: squeeze tree OOB")
			}
			b, err := br.ReadBit()
			if err != nil {
				return nil, err
			}
			idx = int(nodes[idx][b])
		}
		sym := -(idx + 1)
		if sym == 256 {
			break
		}
		if sym < 0 || sym > 255 {
			return nil, fmt.Errorf("lhwarp: invalid squeeze symbol %d", sym)
		}
		out.WriteByte(byte(sym))
		if out.Len() > maxCylData*2 {
			return nil, fmt.Errorf("lhwarp: squeeze overflow")
		}
	}
	return out.Bytes(), nil
}

func crc32NoInit(b []byte) uint32 {
	var c uint32
	for _, v := range b {
		c = crc32.IEEETable[byte(c)^v] ^ (c >> 8)
	}
	return c
}

func decodeCyl(comp []byte, ce cylEntry) ([]byte, error) {
	if ce.dataSize == 0 {
		return make([]byte, rawCylBytes), nil
	}
	capHint, err := archiveutil.CheckOutputSize(int64(ce.dataSize), 0)
	if err != nil {
		return nil, fmt.Errorf("lhwarp: cyl %d: %w", ce.cyl, err)
	}
	var raw []byte
	switch ce.method {
	case methodStored:
		if uint32(len(comp)) < ce.dataSize {
			return nil, fmt.Errorf("lhwarp: truncated stored cyl %d", ce.cyl)
		}
		raw = comp[:ce.dataSize]
	case methodFreeze:
		var out bytes.Buffer
		out.Grow(capHint)
		if err := lzhuf.DecodeLZHUF(bytes.NewReader(comp), &out, int64(ce.dataSize)); err != nil {
			return nil, err
		}
		raw = out.Bytes()
	case methodVaporize:
		var out bytes.Buffer
		out.Grow(capHint)
		cfg := lzwstd.UnixCompressConfig(14, int64(ce.dataSize))
		if err := lzwstd.Decode(bytes.NewReader(comp), &out, cfg); err != nil {
			return nil, err
		}
		raw = out.Bytes()
	case methodSqueeze:
		sq, err := decodeARCSqueeze(bytes.NewReader(comp))
		if err != nil {
			return nil, err
		}
		raw, err = io.ReadAll(io.LimitReader(rle90.NewReader(bytes.NewReader(sq)), int64(ce.dataSize)+16))
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("lhwarp: unsupported method %d", ce.method)
	}

	if uint32(len(raw)) != ce.dataSize {
		return nil, fmt.Errorf("lhwarp: cyl %d size mismatch (got %d, want %d)", ce.cyl, len(raw), ce.dataSize)
	}

	if ce.oldMode {
		var sum uint32
		for _, b := range raw {
			sum += uint32(b)
		}
		if sum != ce.checksum {
			return nil, fmt.Errorf("lhwarp: cyl %d checksum mismatch (got %08X, want %08X)", ce.cyl, sum, ce.checksum)
		}
		out := make([]byte, rawCylBytes)
		copy(out, raw)
		return out, nil
	}

	if got := crc32NoInit(raw); got != ce.checksum {
		// LhWarp v1.1/v1.2's LZHUF encoder can clobber the trailing 16-byte
		// sector label at EOF (which is discarded for .adf output). Accept the
		// cylinder only if zeroing that trailing 16-byte label produces the
		// exact header CRC-32, preserving full 32-bit integrity over all disk data.
		matched := false
		if len(raw) >= labelSize {
			tmp := append([]byte{}, raw...)
			clear(tmp[len(tmp)-labelSize:])
			matched = crc32NoInit(tmp) == ce.checksum
		}
		if !matched {
			return nil, fmt.Errorf("lhwarp: cyl %d CRC-32 mismatch (got %08X, want %08X)", ce.cyl, got, ce.checksum)
		}
	}

	// Expand masked 528-byte blocks (512B sector + 16B label) into 22 * 512B cylinder.
	out := make([]byte, rawCylBytes)
	srcPos := 0
	for s := 0; s < sectorsPerCyl; s++ {
		if (ce.mask & (1 << uint(s))) == 0 {
			continue
		}
		if srcPos+blockWithLbl > len(raw) {
			return nil, fmt.Errorf("lhwarp: cyl %d sector %d exceeds decoded data", ce.cyl, s)
		}
		copy(out[s*sectorSize:(s+1)*sectorSize], raw[srcPos:srcPos+sectorSize])
		srcPos += blockWithLbl
	}
	return out, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "disk.adf"
	}
	low := strings.ToLower(base)
	if strings.HasSuffix(low, ".lhw") && len(base) > 4 {
		return base[:len(base)-4] + ".adf"
	}
	return base + ".adf"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	a, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	// Verify the first non-empty cylinder's decompression and CRC-32 to prevent
	// false positives on binary files lacking an ASCII magic string.
	for _, ce := range a.cylinders {
		if ce.dataSize > 0 {
			comp, err := archiveutil.ReadSlice(r, size, ce.dataOff, int64(ce.crSize))
			if err != nil {
				return format.ProbeResult{}
			}
			if _, err := decodeCyl(comp, ce); err != nil {
				return format.ProbeResult{}
			}
			break
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("v1.%d.%d", a.rev1, a.rev2),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	a, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           int64(a.highCyl+1) * rawCylBytes,
		CompressedSize: size,
		Method:         "LhWarp",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	a, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return err
	}
	outSize := int64(a.highCyl+1) * rawCylBytes
	disk, err := archiveutil.AllocOutput(outSize)
	if err != nil {
		return err
	}
	for _, ce := range a.cylinders {
		comp := data[ce.dataOff : ce.dataOff+int64(ce.crSize)]
		cylBytes, err := decodeCyl(comp, ce)
		if err != nil {
			return err
		}
		copy(disk[ce.cyl*rawCylBytes:(ce.cyl+1)*rawCylBytes], cylBytes)
	}
	entry := format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(disk)),
		CompressedSize: size,
		Method:         "LhWarp",
	}
	return sink.WriteEntry(entry, bytes.NewReader(disk))
}
