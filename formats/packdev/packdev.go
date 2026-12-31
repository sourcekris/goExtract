// Package packdev implements extraction for Amiga PackDev (PKD\x11 / PKD\x13,
// .pkd / .dsq) disk image archives, supporting both raw bitmap-compressed and
// XPK-compressed streams.
package packdev

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	labelSize   = 16
	oldHeadSize = 32
	newHeadSize = 52
)

// XPKDecoder may be registered by pkg/codec/xpk to decompress XPK-packed PackDev chunks.
var XPKDecoder func(data []byte) ([]byte, int, error)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Amiga PackDev (.pkd / .dsq) disk images.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "packdev" }
func (f *Format) Name() string         { return "Amiga PackDev Disk Image" }
func (f *Format) Extensions() []string { return []string{"dsq", "pkd"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	oldMode      bool
	headerSize   int64
	blockNum     uint32
	blockSize    uint32
	reserved     uint32
	trackLength  uint32
	trackSectors uint32
	xpkPacker    uint32
	knownFS      uint16
	totalBytes   int64
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < oldHeadSize {
		return nil, fmt.Errorf("packdev: file too short")
	}
	var raw [newHeadSize]byte
	readLen := int64(newHeadSize)
	if size < readLen {
		readLen = size
	}
	if _, err := r.ReadAt(raw[:readLen], 0); err != nil {
		return nil, err
	}
	if raw[0] != 'P' || raw[1] != 'K' || raw[2] != 'D' || (raw[3] != 0x13 && raw[3] != 0x11) {
		return nil, fmt.Errorf("packdev: invalid magic")
	}
	oldMode := raw[3] == 0x11
	hdrSize := int64(newHeadSize)
	if oldMode {
		hdrSize = oldHeadSize
	} else if size < newHeadSize {
		return nil, fmt.Errorf("packdev: truncated v1.3 header")
	}

	blockNum := binary.BigEndian.Uint32(raw[4:8])
	blockSize := binary.BigEndian.Uint32(raw[8:12])
	reserved := binary.BigEndian.Uint32(raw[12:16])
	trackLen := binary.BigEndian.Uint32(raw[16:20])
	xpkPacker := binary.BigEndian.Uint32(raw[24:28])
	var knownFS uint16
	if oldMode {
		knownFS = binary.BigEndian.Uint16(raw[30:32])
	} else {
		knownFS = binary.BigEndian.Uint16(raw[50:52])
	}

	if blockNum == 0 || blockSize == 0 || blockSize > 65536 || trackLen == 0 || trackLen%blockSize != 0 {
		return nil, fmt.Errorf("packdev: invalid geometry (blocks=%d bsz=%d trk=%d)", blockNum, blockSize, trackLen)
	}
	if reserved > blockNum {
		return nil, fmt.Errorf("packdev: reserved blocks exceed total")
	}
	totalBytes := int64(blockNum) * int64(blockSize)
	if _, err := archiveutil.CheckOutputSize(totalBytes, 0); err != nil {
		return nil, err
	}
	return &header{
		oldMode:      oldMode,
		headerSize:   hdrSize,
		blockNum:     blockNum,
		blockSize:    blockSize,
		reserved:     reserved,
		trackLength:  trackLen,
		trackSectors: trackLen / blockSize,
		xpkPacker:    xpkPacker,
		knownFS:      knownFS,
		totalBytes:   totalBytes,
	}, nil
}

func decodeBitmap(buf []byte, blockNum, reserved uint32) ([]bool, error) {
	need := int((blockNum + 7) / 8)
	if len(buf) < need {
		return nil, fmt.Errorf("packdev: truncated block bitmap")
	}
	cleared := make([]bool, blockNum)
	usable := blockNum - reserved
	for i := uint32(0); i < usable; {
		off := int(i >> 3)
		if off+4 > len(buf) {
			break
		}
		word := binary.BigEndian.Uint32(buf[off : off+4])
		for j := uint32(0); j < 32 && i < usable; j++ {
			if (word & (1 << j)) != 0 {
				cleared[i+reserved] = true
			}
			i++
		}
	}
	return cleared, nil
}

func readXPKChunk(data []byte, pos int, oldMode bool) ([]byte, int, error) {
	if XPKDecoder == nil {
		return nil, pos, fmt.Errorf("packdev: XPK decoder not available")
	}
	if pos+4 > len(data) {
		return nil, pos, fmt.Errorf("packdev: truncated XPK chunk size")
	}
	// 4-byte chunk size prefix followed by XPKF stream and optional 4-byte checksum.
	pos += 4
	raw, consumed, err := XPKDecoder(data[pos:])
	if err != nil {
		return nil, pos, err
	}
	pos += consumed
	if !oldMode {
		if pos+4 > len(data) {
			return nil, pos, fmt.Errorf("packdev: truncated XPK chunk checksum")
		}
		pos += 4
	}
	return raw, pos, nil
}

func decode(data []byte, h *header) ([]byte, error) {
	out, err := archiveutil.AllocOutput(h.totalBytes)
	if err != nil {
		return nil, err
	}
	secSize := int(h.blockSize)
	trSec := int(h.trackSectors)
	pos := int(h.headerSize)

	if h.xpkPacker == 0 {
		var cleared []bool
		if h.knownFS != 0 {
			bmpLen := int(h.blockNum >> 3)
			if pos+bmpLen > len(data) {
				return nil, fmt.Errorf("packdev: truncated bitmap")
			}
			cleared, err = decodeBitmap(data[pos:pos+bmpLen], h.blockNum, h.reserved)
			if err != nil {
				return nil, err
			}
			pos += bmpLen
		}
		numSecs := 0
		for i := 0; i < int(h.blockNum); i++ {
			dstOff := i * secSize
			if cleared != nil && cleared[i] {
				// Already zero-filled.
			} else {
				if pos+secSize > len(data) {
					return nil, fmt.Errorf("packdev: unexpected EOF at block %d", i)
				}
				copy(out[dstOff:dstOff+secSize], data[pos:pos+secSize])
				pos += secSize
				numSecs++
			}
			if (i % trSec) == trSec-1 {
				if numSecs > 0 {
					skip := labelSize * numSecs
					if pos+skip > len(data) {
						return nil, fmt.Errorf("packdev: truncated sector labels at block %d", i)
					}
					pos += skip
				}
				numSecs = 0
			}
		}
		return out, nil
	}

	// XPK-compressed PackDev stream.
	buf, nextPos, err := readXPKChunk(data, pos, h.oldMode)
	if err != nil {
		return nil, err
	}
	pos = nextPos
	bpos := 0
	var cleared []bool
	if h.knownFS != 0 {
		bmpLen := int(h.blockNum >> 3)
		cleared, err = decodeBitmap(buf, h.blockNum, h.reserved)
		if err != nil {
			return nil, err
		}
		bpos += bmpLen
	}

	numSecs := 0
	for i := 0; i < int(h.blockNum); i++ {
		dstOff := i * secSize
		if cleared != nil && cleared[i] {
			// Already zero-filled.
		} else {
			numSecs++
			rem := len(buf) - bpos
			if rem >= secSize {
				copy(out[dstOff:dstOff+secSize], buf[bpos:bpos+secSize])
				bpos += secSize
			} else {
				copied := 0
				if rem > 0 {
					copy(out[dstOff:dstOff+rem], buf[bpos:bpos+rem])
					copied = rem
					bpos += rem
				}
				bpos -= len(buf)
				buf, nextPos, err = readXPKChunk(data, pos, h.oldMode)
				if err != nil {
					return nil, err
				}
				pos = nextPos
				need := secSize - copied
				if bpos < 0 || bpos+need > len(buf) {
					return nil, fmt.Errorf("packdev: short XPK chunk at block %d", i)
				}
				copy(out[dstOff+copied:dstOff+secSize], buf[bpos:bpos+need])
				bpos += need
			}
		}
		if (i % trSec) == trSec-1 {
			bpos += labelSize * numSecs
			numSecs = 0
		}
	}
	return out, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "disk.adf"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".dsq", ".pkd"} {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)] + ".adf"
		}
	}
	return base + ".adf"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	v := "PKD13"
	if h.oldMode {
		v = "PKD11"
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: v}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	method := "Raw"
	if h.xpkPacker != 0 {
		var tag [4]byte
		binary.BigEndian.PutUint32(tag[:], h.xpkPacker)
		method = "XPK-" + string(tag[:])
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
	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return err
	}
	raw, err := decode(data, h)
	if err != nil {
		return err
	}
	entry := format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: size,
		Method:         "PackDev",
	}
	return sink.WriteEntry(entry, bytes.NewReader(raw))
}
