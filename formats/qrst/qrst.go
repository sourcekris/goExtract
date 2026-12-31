// Package qrst implements extraction for Compaq QRST (Quick Release Sector
// Transfer) floppy disk image archives across both v1–v4 (track-based raw,
// blank, and alternating literal/repeat RLE) and v5 (PKWARE DCL Implode with
// IEEE CRC-32 verification).
package qrst

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic         = "QRST"
	baseHeadSize  = 796 // 0x31C
	v5HeadSize    = 821 // 0x335
	sectorSize    = 512
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Compaq QRST disk images.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "qrst" }
func (f *Format) Name() string         { return "Compaq QRST Disk Image" }
func (f *Format) Extensions() []string { return []string{"qrst"} }
func (f *Format) Headerless() bool     { return false }

type diskGeom struct {
	cyls    int
	heads   int
	sectors int
}

var capacityTable = [8]diskGeom{
	{},
	{cyls: 40, heads: 2, sectors: 9},  // 1: 360 KB
	{cyls: 80, heads: 2, sectors: 15}, // 2: 1.2 MB
	{cyls: 80, heads: 2, sectors: 9},  // 3: 720 KB
	{cyls: 80, heads: 2, sectors: 18}, // 4: 1.44 MB
	{cyls: 40, heads: 1, sectors: 8},  // 5: 160 KB
	{cyls: 40, heads: 1, sectors: 9},  // 6: 180 KB
	{cyls: 40, heads: 2, sectors: 8},  // 7: 320 KB
}

type header struct {
	version    float32
	capCode    uint8
	geom       diskGeom
	trackBytes int
	totalBytes int64
	flag       uint8
	// v5 fields (flag == 2)
	v5Off  int64
	v5Len  int64
	v5CRC  uint32
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < baseHeadSize+4 {
		return nil, fmt.Errorf("qrst: file too short")
	}
	readLen := int64(v5HeadSize)
	if size < readLen {
		readLen = baseHeadSize
	}
	var head [v5HeadSize]byte
	if _, err := r.ReadAt(head[:readLen], 0); err != nil {
		return nil, err
	}
	if string(head[0:4]) != magic {
		return nil, fmt.Errorf("qrst: invalid magic")
	}
	ver := math.Float32frombits(binary.LittleEndian.Uint32(head[4:8]))
	capCode := head[12]
	if capCode < 1 || capCode > 7 {
		return nil, fmt.Errorf("qrst: invalid capacity code %d", capCode)
	}
	geom := capacityTable[capCode]
	trackBytes := geom.sectors * sectorSize
	totalBytes := int64(geom.cyls) * int64(geom.heads) * int64(trackBytes)
	if _, err := archiveutil.CheckOutputSize(totalBytes, 0); err != nil {
		return nil, err
	}

	flag := head[0x31b]
	h := &header{
		version:    ver,
		capCode:    capCode,
		geom:       geom,
		trackBytes: trackBytes,
		totalBytes: totalBytes,
		flag:       flag,
	}

	switch flag {
	case 0:
		// Pre-v5 sequential tracks starting at 0x31C; sanity-check first track header.
		var th [3]byte
		if _, err := r.ReadAt(th[:], baseHeadSize); err != nil {
			return nil, err
		}
		if int(th[0]) >= geom.cyls || int(th[1]) >= geom.heads || th[2] > 2 {
			return nil, fmt.Errorf("qrst: invalid first track header (%d/%d type=%d)", th[0], th[1], th[2])
		}
	case 2:
		if readLen < v5HeadSize {
			return nil, fmt.Errorf("qrst: truncated v5 header")
		}
		off := int64(binary.LittleEndian.Uint32(head[0x31d:0x321]))
		clen := int64(binary.LittleEndian.Uint32(head[0x321:0x325]))
		crc := binary.LittleEndian.Uint32(head[0x325:0x329])
		if off < v5HeadSize || clen <= 2 || off+clen > size || size-(off+clen) > 4 {
			return nil, fmt.Errorf("qrst: invalid v5 payload bounds (off=%d len=%d size=%d)", off, clen, size)
		}
		h.v5Off = off
		h.v5Len = clen
		h.v5CRC = crc
	default:
		return nil, fmt.Errorf("qrst: unsupported format flag %d", flag)
	}
	return h, nil
}

func expandTrackRLE(src []byte, dst []byte) error {
	pos := 0
	out := 0
	for pos < len(src) {
		litLen := int(src[pos])
		pos++
		if pos >= len(src) && litLen > 0 {
			return fmt.Errorf("qrst: RLE ends mid-literal")
		}
		if pos+litLen > len(src) {
			litLen = len(src) - pos
		}
		if out+litLen > len(dst) {
			litLen = len(dst) - out
		}
		copy(dst[out:out+litLen], src[pos:pos+litLen])
		pos += litLen
		out += litLen
		if pos >= len(src) {
			break
		}
		if pos+2 > len(src) {
			return fmt.Errorf("qrst: RLE ends mid-repeat")
		}
		repLen := int(src[pos])
		repByte := src[pos+1]
		pos += 2
		if out+repLen > len(dst) {
			repLen = len(dst) - out
		}
		for i := 0; i < repLen; i++ {
			dst[out+i] = repByte
		}
		out += repLen
	}
	return nil
}

func decode(r io.ReaderAt, size int64, h *header) ([]byte, error) {
	if h.flag == 2 {
		comp, err := archiveutil.ReadSlice(r, size, h.v5Off, h.v5Len)
		if err != nil {
			return nil, err
		}
		if h.v5CRC != 0 && crc32.ChecksumIEEE(comp) != h.v5CRC {
			return nil, fmt.Errorf("qrst: v5 compressed CRC-32 mismatch (got 0x%08x, want 0x%08x)",
				crc32.ChecksumIEEE(comp), h.v5CRC)
		}
		dr, err := dcl.NewReader(bytes.NewReader(comp))
		if err != nil {
			return nil, fmt.Errorf("qrst: v5 DCL implode init failed: %w", err)
		}
		defer dr.Close()
		raw, err := io.ReadAll(io.LimitReader(dr, h.totalBytes+1))
		if err != nil {
			return nil, fmt.Errorf("qrst: v5 DCL implode decode failed: %w", err)
		}
		if int64(len(raw)) != h.totalBytes {
			return nil, fmt.Errorf("qrst: v5 decoded size %d != geometry %d", len(raw), h.totalBytes)
		}
		return raw, nil
	}

	data, err := archiveutil.ReadSlice(r, size, baseHeadSize, size-baseHeadSize)
	if err != nil {
		return nil, err
	}
	disk, err := archiveutil.AllocOutput(h.totalBytes)
	if err != nil {
		return nil, err
	}

	pos := 0
	for pos+3 <= len(data) {
		cyl := int(data[pos])
		head := int(data[pos+1])
		ctype := data[pos+2]
		pos += 3
		if cyl >= h.geom.cyls || head >= h.geom.heads {
			return nil, fmt.Errorf("qrst: track (%d/%d) out of geometry (%d/%d)", cyl, head, h.geom.cyls, h.geom.heads)
		}
		dstOff := (cyl*h.geom.heads + head) * h.trackBytes
		dst := disk[dstOff : dstOff+h.trackBytes]

		switch ctype {
		case 0: // uncompressed
			if pos+h.trackBytes > len(data) {
				return nil, fmt.Errorf("qrst: truncated raw track %d/%d", cyl, head)
			}
			copy(dst, data[pos:pos+h.trackBytes])
			pos += h.trackBytes
		case 1: // blank fill
			if pos >= len(data) {
				return nil, fmt.Errorf("qrst: truncated blank track %d/%d", cyl, head)
			}
			fill := data[pos]
			pos++
			for i := range dst {
				dst[i] = fill
			}
		case 2: // RLE compressed
			if pos+2 > len(data) {
				return nil, fmt.Errorf("qrst: truncated RLE track header %d/%d", cyl, head)
			}
			clen := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
			pos += 2
			if pos+clen > len(data) {
				return nil, fmt.Errorf("qrst: truncated RLE track %d/%d (%d bytes)", cyl, head, clen)
			}
			if err := expandTrackRLE(data[pos:pos+clen], dst); err != nil {
				return nil, err
			}
			pos += clen
		default:
			return nil, fmt.Errorf("qrst: unknown track compression type %d at %d/%d", ctype, cyl, head)
		}
	}
	return disk, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "disk.img"
	}
	if strings.HasSuffix(strings.ToLower(base), ".qrst") && len(base) > 5 {
		return base[:len(base)-5] + ".img"
	}
	return base + ".img"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := "v1-RLE"
	if h.flag == 2 {
		variant = "v5-DCL"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	method := "QRST-RLE"
	if h.flag == 2 {
		method = "QRST-v5-DCL"
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           h.totalBytes,
		CompressedSize: size,
		Method:         method,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	disk, err := decode(r, size, h)
	if err != nil {
		return err
	}
	method := "QRST-RLE"
	if h.flag == 2 {
		method = "QRST-v5-DCL"
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(disk)),
		CompressedSize: size,
		Method:         method,
	}, bytes.NewReader(disk))
}
