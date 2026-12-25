package squeeze

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/rle90"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magicSQ  uint16 = 0xff76 // 0x76, 0xFF
	magicSQ2 uint16 = 0xfffa // 0xFA, 0xFF
	magicTS  uint16 = 0xff77 // optional trailing DOS timestamp record
	maxNodes        = 256
	stopCode        = 256
)

func init() {
	format.Register(&Format{})
}

// Format implements CP/M Squeeze (76 FF) and Squeeze v2 / SQ2 (FA FF) extraction.
type Format struct{}

func (f *Format) ID() string           { return "squeeze" }
func (f *Format) Name() string         { return "CP/M Squeeze (SQ / SQ2)" }
func (f *Format) Extensions() []string { return []string{"sq", "sq2", "qqq", "zsq"} }
func (f *Format) Headerless() bool     { return false }

type squeezeHeader struct {
	isSQ2    bool
	name     string
	checksum uint16
	dataOff  int64
	nodes    [][2]int16
	bitsOff  int64
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := "SQ"
	if hdr.isSQ2 {
		variant = "SQ2"
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variant}
}

func readCPMNameField(r io.ReaderAt, size, off int64) (string, int64, error) {
	maxScan := int64(300)
	if size-off < maxScan {
		maxScan = size - off
	}
	if maxScan <= 0 {
		return "", 0, fmt.Errorf("squeeze: truncated filename")
	}
	buf := make([]byte, maxScan)
	if _, err := r.ReadAt(buf, off); err != nil {
		return "", 0, err
	}

	const (
		stFilename = iota
		stComment
		stDate
		stNeutral
	)
	state := stFilename
	foundDot := false
	extCount := 0
	var fn strings.Builder

	for i, b1 := range buf {
		if b1 == 0 {
			name := strings.TrimRight(fn.String(), " ")
			if strings.HasSuffix(name, ".") && !strings.HasSuffix(name, "..") {
				name = strings.TrimSuffix(name, ".")
			}
			if name == "" {
				return "", 0, fmt.Errorf("squeeze: empty filename")
			}
			return name, int64(i + 1), nil
		}
		b2 := b1 & 0x7f
		switch {
		case b2 == 0x01:
			state = stDate
		case state == stFilename && b2 == '[':
			state = stComment
		case state == stFilename && extCount >= 3:
			state = stNeutral
		case state == stFilename:
			if b2 < 0x20 || b2 > 0x7e {
				return "", 0, fmt.Errorf("squeeze: non-printable filename byte 0x%02x", b2)
			}
			fn.WriteByte(b2)
			if foundDot {
				extCount++
			} else if b2 == '.' {
				foundDot = true
			}
		case state == stComment && b2 == ']':
			state = stNeutral
		}
	}
	return "", 0, fmt.Errorf("squeeze: unterminated filename")
}

func readNulString(r io.ReaderAt, size, off int64) (string, int64, error) {
	maxScan := int64(300)
	if size-off < maxScan {
		maxScan = size - off
	}
	if maxScan <= 0 {
		return "", 0, fmt.Errorf("squeeze: truncated string")
	}
	buf := make([]byte, maxScan)
	if _, err := r.ReadAt(buf, off); err != nil {
		return "", 0, err
	}
	idx := bytes.IndexByte(buf, 0)
	if idx < 0 {
		return "", 0, fmt.Errorf("squeeze: unterminated string")
	}
	return string(buf[:idx]), int64(idx + 1), nil
}

func parseHeader(r io.ReaderAt, size int64) (*squeezeHeader, error) {
	if size < 8 {
		return nil, fmt.Errorf("squeeze: file too small (%d bytes)", size)
	}
	var magicBuf [2]byte
	if _, err := r.ReadAt(magicBuf[:], 0); err != nil {
		return nil, err
	}
	sig := binary.LittleEndian.Uint16(magicBuf[:])
	if sig != magicSQ && sig != magicSQ2 {
		return nil, fmt.Errorf("squeeze: invalid magic 0x%04x", sig)
	}

	hdr := &squeezeHeader{isSQ2: sig == magicSQ2}
	var pos int64 = 2

	if !hdr.isSQ2 {
		var ck [2]byte
		if _, err := r.ReadAt(ck[:], pos); err != nil {
			return nil, err
		}
		hdr.checksum = binary.LittleEndian.Uint16(ck[:])
		pos += 2

		name, n, err := readCPMNameField(r, size, pos)
		if err != nil {
			return nil, err
		}
		hdr.name = name
		pos += n
	} else {
		name, n, err := readCPMNameField(r, size, pos)
		if err != nil {
			return nil, err
		}
		hdr.name = name
		pos += n

		// Timestamp string + comment string + 0x1A + uint16 checksum + 4 unknown bytes.
		_, n, err = readNulString(r, size, pos)
		if err != nil {
			return nil, err
		}
		pos += n
		_, n, err = readNulString(r, size, pos)
		if err != nil {
			return nil, err
		}
		pos += n

		if pos+7 > size {
			return nil, fmt.Errorf("squeeze: truncated SQ2 header")
		}
		var meta [7]byte
		if _, err := r.ReadAt(meta[:], pos); err != nil {
			return nil, err
		}
		if meta[0] != 0x1a {
			return nil, fmt.Errorf("squeeze: missing SQ2 0x1A delimiter")
		}
		hdr.checksum = binary.LittleEndian.Uint16(meta[1:3])
		pos += 7
	}

	hdr.dataOff = pos
	if pos+2 > size {
		return nil, fmt.Errorf("squeeze: truncated Huffman node count")
	}
	var ncBuf [2]byte
	if _, err := r.ReadAt(ncBuf[:], pos); err != nil {
		return nil, err
	}
	nodeCount := int(binary.LittleEndian.Uint16(ncBuf[:]))
	if nodeCount > maxNodes {
		return nil, fmt.Errorf("squeeze: invalid Huffman node count %d", nodeCount)
	}
	pos += 2

	treeBytes := int64(nodeCount) * 4
	if pos+treeBytes > size {
		return nil, fmt.Errorf("squeeze: truncated Huffman node table")
	}
	rawTree := make([]byte, treeBytes)
	if treeBytes > 0 {
		if _, err := r.ReadAt(rawTree, pos); err != nil {
			return nil, err
		}
	}
	nodes := make([][2]int16, nodeCount)
	for i := 0; i < nodeCount; i++ {
		c0 := int16(binary.LittleEndian.Uint16(rawTree[i*4 : i*4+2]))
		c1 := int16(binary.LittleEndian.Uint16(rawTree[i*4+2 : i*4+4]))
		if !validChild(c0, nodeCount) || !validChild(c1, nodeCount) {
			return nil, fmt.Errorf("squeeze: invalid Huffman child pointer at node %d", i)
		}
		nodes[i] = [2]int16{c0, c1}
	}
	hdr.nodes = nodes
	hdr.bitsOff = pos + treeBytes
	return hdr, nil
}

func validChild(v int16, nodeCount int) bool {
	if v >= 0 {
		return int(v) < nodeCount
	}
	leaf := -(int(v) + 1)
	return leaf >= 0 && leaf <= stopCode
}

func decodePayload(r io.ReaderAt, size int64, hdr *squeezeHeader) ([]byte, time.Time, error) {
	var huffOut bytes.Buffer
	endOff := hdr.bitsOff

	if len(hdr.nodes) > 0 {
		compLen := size - hdr.bitsOff
		if compLen < 0 {
			return nil, time.Time{}, fmt.Errorf("squeeze: negative compressed stream size")
		}
		comp := make([]byte, compLen)
		if compLen > 0 {
			if _, err := r.ReadAt(comp, hdr.bitsOff); err != nil {
				return nil, time.Time{}, err
			}
		}

		byteIdx := 0
		var bitBuf byte
		bitsLeft := 0

		readBit := func() (int, bool) {
			if bitsLeft == 0 {
				if byteIdx >= len(comp) {
					return 0, false
				}
				bitBuf = comp[byteIdx]
				byteIdx++
				bitsLeft = 8
			}
			b := int(bitBuf & 1)
			bitBuf >>= 1
			bitsLeft--
			return b, true
		}

		for {
			node := 0
			depth := 0
			stopped := false
			for {
				b, ok := readBit()
				if !ok {
					stopped = true
					break
				}
				next := hdr.nodes[node][b]
				if next < 0 {
					sym := -(int(next) + 1)
					if sym == stopCode {
						stopped = true
					} else {
						huffOut.WriteByte(byte(sym))
					}
					break
				}
				node = int(next)
				depth++
				if depth > len(hdr.nodes)+1 {
					return nil, time.Time{}, fmt.Errorf("squeeze: cyclic Huffman tree")
				}
			}
			if stopped {
				break
			}
		}
		endOff = hdr.bitsOff + int64(byteIdx)
	}

	raw, err := io.ReadAll(rle90.NewReader(&huffOut))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("squeeze: rle90 decode: %w", err)
	}

	if got := crc16.Sum16(raw); got != hdr.checksum {
		return nil, time.Time{}, fmt.Errorf("squeeze: checksum mismatch for %q (expected 0x%04X, got 0x%04X)", hdr.name, hdr.checksum, got)
	}

	var modTime time.Time
	if !hdr.isSQ2 && endOff+8 <= size {
		var tsBuf [8]byte
		if _, err := r.ReadAt(tsBuf[:], endOff); err == nil {
			sig := binary.LittleEndian.Uint16(tsBuf[0:2])
			dosDate := binary.LittleEndian.Uint16(tsBuf[2:4])
			dosTime := binary.LittleEndian.Uint16(tsBuf[4:6])
			tsSum := binary.LittleEndian.Uint16(tsBuf[6:8])
			if sig == magicTS && uint16(sig+dosDate+dosTime) == tsSum {
				modTime = archtime.FromDOSParts(dosDate, dosTime)
			}
		}
	}

	return raw, modTime, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	raw, modTime, err := decodePayload(r, size, hdr)
	if err != nil {
		return nil, err
	}
	method := "Squeeze (Huffman+RLE90)"
	if hdr.isSQ2 {
		method = "SQ2 (Huffman+RLE90)"
	}
	return []format.Entry{{
		Name:           hdr.name,
		Size:           int64(len(raw)),
		CompressedSize: size - hdr.dataOff,
		ModTime:        modTime,
		Method:         method,
		CRC:            uint32(hdr.checksum),
		HasCRC:         true,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	raw, modTime, err := decodePayload(r, size, hdr)
	if err != nil {
		return err
	}
	method := "Squeeze (Huffman+RLE90)"
	if hdr.isSQ2 {
		method = "SQ2 (Huffman+RLE90)"
	}
	entry := format.Entry{
		Name:           hdr.name,
		Size:           int64(len(raw)),
		CompressedSize: size - hdr.dataOff,
		ModTime:        modTime,
		Method:         method,
		CRC:            uint32(hdr.checksum),
		HasCRC:         true,
	}
	return sink.WriteEntry(entry, bytes.NewReader(raw))
}
