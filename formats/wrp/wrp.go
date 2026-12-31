// Package wrp implements extraction for Amiga Warp v1.1 (.wrp) floppy disk
// archives supporting Store (0), 12-bit Unix LZW + RLE90 (1), ARC Squeeze
// Huffman + RLE90 (2), and RLE90 (3) track compression with CRC-16/ARC verification.
package wrp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/codec/rle90"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	warpMagic       = "Warp v1.1\x00"
	trackHeaderSize = 26
	sectorsPerSide  = 11
	sectorSize      = 512
	labelSize       = 16
	rawTrackBytes   = sectorsPerSide * sectorSize             // 5632
	fullTrackBytes  = sectorsPerSide * (sectorSize + labelSize) // 5808
	totalCyls       = 80
	diskBytes       = totalCyls * 2 * rawTrackBytes // 901120
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Amiga Warp v1.1 (.wrp) disk images.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "wrp" }
func (f *Format) Name() string         { return "Amiga Warp Disk Image" }
func (f *Format) Extensions() []string { return []string{"wrp"} }
func (f *Format) Headerless() bool     { return false }

type trackRec struct {
	track   uint16
	side    int // 0=TOP, 1=BOT, -1=comment/other
	algo    uint8
	crc16   uint16
	dataOff int64
	compLen int64
}

func parseTracks(r io.ReaderAt, size int64) ([]trackRec, error) {
	if size < trackHeaderSize {
		return nil, fmt.Errorf("wrp: file too short")
	}
	var tracks []trackRec
	var hdr [trackHeaderSize]byte
	pos := int64(0)
	for pos+trackHeaderSize <= size {
		if _, err := r.ReadAt(hdr[:], pos); err != nil {
			return nil, err
		}
		if string(hdr[0:10]) != warpMagic {
			if len(tracks) == 0 {
				return nil, fmt.Errorf("wrp: invalid magic")
			}
			break
		}
		if hdr[18] != 0 || hdr[19] > 3 {
			return nil, fmt.Errorf("wrp: unsupported method %d", hdr[19])
		}
		trk := binary.BigEndian.Uint16(hdr[10:12])
		side := -1
		switch string(hdr[12:16]) {
		case "TOP\x00":
			side = 0
		case "BOT\x00":
			side = 1
		}
		crcVal := binary.BigEndian.Uint16(hdr[20:22])
		compLen := int64(binary.BigEndian.Uint32(hdr[22:26]))
		dataOff := pos + trackHeaderSize
		if compLen < 0 || dataOff+compLen > size {
			return nil, fmt.Errorf("wrp: track %d exceeds archive bounds", trk)
		}
		tracks = append(tracks, trackRec{
			track:   trk,
			side:    side,
			algo:    hdr[19],
			crc16:   crcVal,
			dataOff: dataOff,
			compLen: compLen,
		})
		pos = dataOff + compLen
	}
	if len(tracks) == 0 {
		return nil, fmt.Errorf("wrp: no tracks found")
	}
	return tracks, nil
}

// decodeARCSqueeze decodes classic ARC/SQ Huffman tree encoding (16-bit LE node
// count + signed 16-bit LE children, LSB bitstream, SPEOF = 256).
func decodeARCSqueeze(r io.Reader) ([]byte, error) {
	br := bitreader.NewLSB(r)
	nNodesRaw, err := br.ReadBits(16)
	if err != nil {
		return nil, err
	}
	numNodes := int(int16(nNodesRaw))
	if numNodes < 0 || numNodes >= 257 {
		return nil, fmt.Errorf("wrp: invalid squeeze node count %d", numNodes)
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
				return nil, fmt.Errorf("wrp: squeeze tree index out of bounds")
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
			return nil, fmt.Errorf("wrp: invalid squeeze symbol %d", sym)
		}
		out.WriteByte(byte(sym))
		if out.Len() > fullTrackBytes*2 {
			return nil, fmt.Errorf("wrp: squeeze track overflow")
		}
	}
	return out.Bytes(), nil
}

func decodeTrack(comp []byte, algo uint8) ([]byte, error) {
	switch algo {
	case 0: // Store
		return comp, nil
	case 1: // 12-bit Unix LZW + RLE90 (leading byte == 12)
		if len(comp) < 1 || comp[0] != 12 {
			return nil, fmt.Errorf("wrp: invalid LZW header byte")
		}
		var lzwOut bytes.Buffer
		cfg := lzwstd.UnixCompressConfig(12, -1)
		if err := lzwstd.Decode(bytes.NewReader(comp[1:]), &lzwOut, cfg); err != nil {
			return nil, err
		}
		return io.ReadAll(io.LimitReader(rle90.NewReader(&lzwOut), fullTrackBytes+16))
	case 2: // ARC Squeeze + RLE90
		sqOut, err := decodeARCSqueeze(bytes.NewReader(comp))
		if err != nil {
			return nil, err
		}
		return io.ReadAll(io.LimitReader(rle90.NewReader(bytes.NewReader(sqOut)), fullTrackBytes+16))
	case 3: // RLE90 only
		return io.ReadAll(io.LimitReader(rle90.NewReader(bytes.NewReader(comp)), fullTrackBytes+16))
	default:
		return nil, fmt.Errorf("wrp: unknown algorithm %d", algo)
	}
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "disk.adf"
	}
	low := strings.ToLower(base)
	if strings.HasSuffix(low, ".wrp") && len(base) > 4 {
		return base[:len(base)-4] + ".adf"
	}
	return base + ".adf"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseTracks(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "v1.1"}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	if _, err := parseTracks(r, size); err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           diskBytes,
		CompressedSize: size,
		Method:         "Warp",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	tracks, err := parseTracks(r, size)
	if err != nil {
		return err
	}
	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return err
	}
	disk, err := archiveutil.AllocOutput(diskBytes)
	if err != nil {
		return err
	}

	for _, tr := range tracks {
		comp := data[tr.dataOff : tr.dataOff+tr.compLen]
		raw, err := decodeTrack(comp, tr.algo)
		if err != nil {
			return fmt.Errorf("wrp: track %d side %d: %w", tr.track, tr.side, err)
		}
		if tr.side >= 0 && int(tr.track) < totalCyls {
			if len(raw) < rawTrackBytes {
				return fmt.Errorf("wrp: short decoded track %d/%d (%d bytes)", tr.track, tr.side, len(raw))
			}
			checkLen := len(raw)
			if checkLen > fullTrackBytes {
				checkLen = fullTrackBytes
			}
			if got := crc16.ChecksumARC(raw[:checkLen]); got != tr.crc16 {
				return fmt.Errorf("wrp: CRC-16 mismatch on track %d/%d (got %04X, want %04X)", tr.track, tr.side, got, tr.crc16)
			}
			dstOff := int(tr.track)*2*rawTrackBytes + tr.side*rawTrackBytes
			copy(disk[dstOff:dstOff+rawTrackBytes], raw[:rawTrackBytes])
		}
	}

	entry := format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(disk)),
		CompressedSize: size,
		Method:         "Warp",
	}
	return sink.WriteEntry(entry, bytes.NewReader(disk))
}
