package binhex

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/rle90"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	binhexAlphabet   = "!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr"
	binhexProbeScan  = 8192
	binhexMaxHdrSize = 1 + 63 + 1 + 4 + 4 + 2 + 4 + 4 + 2 // 85 bytes
)

var (
	binhexDecodeTable [256]byte

	binhexIntro1 = []byte("(This file must be converted with BinHex")
	binhexIntro2 = []byte("(This file may be decompressed with BinHex")
	binhexIntro3 = []byte("\x81\x69\x82\xb1\x82\xcc\x83\x74\x83\x40\x83\x43\x83\x8b\x82\xcd BinHex")
)

func init() {
	for i := range binhexDecodeTable {
		binhexDecodeTable[i] = 0xFF
	}
	for i := 0; i < len(binhexAlphabet); i++ {
		binhexDecodeTable[binhexAlphabet[i]] = byte(i)
	}
	format.Register(&Format{})
}

// Format implements native extraction for Macintosh BinHex 4.0 (.hqx) files,
// performing 6-bit decoding, RLE90 decompression, and CRC-16/XMODEM verification
// of header, data fork, and resource fork.
type Format struct{}

func (f *Format) ID() string           { return "binhex" }
func (f *Format) Name() string         { return "Macintosh BinHex 4.0" }
func (f *Format) Extensions() []string { return []string{"hqx"} }
func (f *Format) Headerless() bool     { return false }

type binhexHeader struct {
	payloadStart int64 // byte offset right after opening ':'
	hasBanner    bool
	name         string
	fileType     string
	creator      string
	flags        uint16
	dataLen      int64
	rsrcLen      int64
	hdrCRC       uint16
	hdrByteLen   int64
}

// findPayloadStart scans at most binhexProbeScan bytes to locate the opening ':'
// of the BinHex 4.0 payload.
func findPayloadStart(r io.ReaderAt, size int64) (int64, bool, error) {
	scanLen := size
	if scanLen > binhexProbeScan {
		scanLen = binhexProbeScan
	}
	if scanLen <= 0 {
		return 0, false, errors.New("binhex: empty input")
	}
	buf := make([]byte, int(scanLen))
	if _, err := r.ReadAt(buf, 0); err != nil {
		return 0, false, err
	}

	pos := -1
	for _, intro := range [][]byte{binhexIntro1, binhexIntro2, binhexIntro3} {
		if idx := bytes.Index(buf, intro); idx >= 0 {
			pos = idx + len(intro)
			break
		}
	}
	if pos >= 0 {
		// Advance past end of banner line.
		for pos < len(buf) && buf[pos] != '\n' && buf[pos] != '\r' {
			pos++
		}
		// Skip line breaks and whitespace until opening ':'.
		for pos < len(buf) && (buf[pos] == '\n' || buf[pos] == '\r' || buf[pos] == ' ' || buf[pos] == '\t') {
			pos++
		}
		if pos < len(buf) && buf[pos] == ':' {
			return int64(pos + 1), true, nil
		}
		return 0, false, errors.New("binhex: missing opening ':' after banner")
	}

	// Bare BinHex payload starting directly at ':' (skip leading whitespace).
	p := 0
	for p < len(buf) && (buf[p] == '\n' || buf[p] == '\r' || buf[p] == ' ' || buf[p] == '\t') {
		p++
	}
	if p < len(buf) && buf[p] == ':' {
		return int64(p + 1), false, nil
	}
	return 0, false, errors.New("binhex: signature not found")
}

// sixBitReader streams 6-bit BinHex symbols from r starting at offset start
// until the closing ':' marker.
type sixBitReader struct {
	r        io.Reader
	buf      [4096]byte
	pos      int
	n        int
	bitBuf   uint32
	bitsUsed int
	done     bool
	sawClose bool
	err      error
}

func newSixBitReader(r io.Reader) *sixBitReader {
	return &sixBitReader{r: r}
}

func (s *sixBitReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	out := 0
	for out < len(p) {
		if s.bitsUsed >= 8 {
			s.bitsUsed -= 8
			p[out] = byte(s.bitBuf >> uint(s.bitsUsed))
			out++
			continue
		}
		if s.done {
			if out > 0 {
				return out, nil
			}
			return 0, io.EOF
		}
		if s.err != nil {
			if out > 0 {
				return out, nil
			}
			return 0, s.err
		}
		if s.pos >= s.n {
			n, err := s.r.Read(s.buf[:])
			if n > 0 {
				s.pos = 0
				s.n = n
			} else if err != nil {
				if errors.Is(err, io.EOF) {
					s.err = io.ErrUnexpectedEOF
				} else {
					s.err = err
				}
				if out > 0 {
					return out, nil
				}
				return 0, s.err
			}
		}
		b := s.buf[s.pos]
		s.pos++
		if b == ':' {
			s.done = true
			s.sawClose = true
			if out > 0 {
				return out, nil
			}
			return 0, io.EOF
		}
		if b == '\n' || b == '\r' || b == ' ' || b == '\t' {
			continue
		}
		v := binhexDecodeTable[b]
		if v >= 64 {
			s.err = fmt.Errorf("binhex: invalid encoded byte 0x%02X", b)
			if out > 0 {
				return out, nil
			}
			return 0, s.err
		}
		s.bitBuf = (s.bitBuf << 6) | uint32(v)
		s.bitsUsed += 6
	}
	return out, nil
}

// parseHeader decodes ONLY the BinHex binary header (at most 85 RLE-expanded bytes)
// and validates its CRC-16/XMODEM checksum so Probe() and List() run in O(1) memory.
func parseHeader(r io.ReaderAt, size int64) (*binhexHeader, error) {
	start, hasBanner, err := findPayloadStart(r, size)
	if err != nil {
		return nil, err
	}
	if start >= size {
		return nil, errors.New("binhex: truncated payload")
	}

	// Read at most 512 encoded bytes for header decoding (85 expanded bytes <= ~120 encoded bytes).
	hdrEncodedMax := size - start
	if hdrEncodedMax > 512 {
		hdrEncodedMax = 512
	}
	sr := io.NewSectionReader(r, start, hdrEncodedMax)
	dec := rle90.NewReader(newSixBitReader(sr))

	var lenBuf [1]byte
	if _, err := io.ReadFull(dec, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("binhex: read filename length: %w", err)
	}
	nameLen := int(lenBuf[0])
	if nameLen < 1 || nameLen > 63 {
		return nil, fmt.Errorf("binhex: invalid filename length %d", nameLen)
	}

	restLen := nameLen + 1 + 4 + 4 + 2 + 4 + 4 + 2 // name + ver + type + creator + flags + dlen + rlen + hcrc
	hdr := make([]byte, 1+restLen)
	hdr[0] = lenBuf[0]
	if _, err := io.ReadFull(dec, hdr[1:]); err != nil {
		return nil, fmt.Errorf("binhex: read header: %w", err)
	}

	if hdr[1+nameLen] != 0x00 {
		return nil, fmt.Errorf("binhex: unsupported header version 0x%02X", hdr[1+nameLen])
	}

	wantCRC := binary.BigEndian.Uint16(hdr[len(hdr)-2:])
	gotCRC := crc16.ChecksumXMODEM(hdr[:len(hdr)-2])
	if gotCRC != wantCRC {
		return nil, fmt.Errorf("binhex: header CRC-16 mismatch (expected %04X, got %04X)", wantCRC, gotCRC)
	}

	pos := 1 + nameLen + 1
	fileType := string(hdr[pos : pos+4])
	pos += 4
	creator := string(hdr[pos : pos+4])
	pos += 4
	flags := binary.BigEndian.Uint16(hdr[pos : pos+2])
	pos += 2
	dataLen := int64(binary.BigEndian.Uint32(hdr[pos : pos+4]))
	pos += 4
	rsrcLen := int64(binary.BigEndian.Uint32(hdr[pos : pos+4]))

	if _, err := archiveutil.CheckOutputSize(dataLen+rsrcLen, 0); err != nil {
		return nil, fmt.Errorf("binhex: %w", err)
	}

	name := strings.TrimSpace(string(bytes.TrimRight(hdr[1:1+nameLen], "\x00")))
	if name == "" {
		name = "binhex.out"
	}

	return &binhexHeader{
		payloadStart: start,
		hasBanner:    hasBanner,
		name:         name,
		fileType:     fileType,
		creator:      creator,
		flags:        flags,
		dataLen:      dataLen,
		rsrcLen:      rsrcLen,
		hdrCRC:       wantCRC,
		hdrByteLen:   int64(len(hdr)),
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	// If there is no banner, also require a closing ':' near EOF to avoid false positives.
	if !h.hasBanner {
		tailLen := size
		if tailLen > 64 {
			tailLen = 64
		}
		tail := make([]byte, int(tailLen))
		if _, err := r.ReadAt(tail, size-tailLen); err != nil {
			return format.ProbeResult{}
		}
		trimmed := bytes.TrimRight(tail, " \t\r\n")
		if len(trimmed) == 0 || trimmed[len(trimmed)-1] != ':' {
			return format.ProbeResult{}
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "BinHex 4.0",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	var out []format.Entry
	if h.dataLen > 0 || h.rsrcLen == 0 {
		out = append(out, format.Entry{
			Name:           h.name,
			Size:           h.dataLen,
			CompressedSize: -1,
			Method:         "BinHex 4.0",
		})
	}
	if h.rsrcLen > 0 {
		out = append(out, format.Entry{
			Name:           h.name + ".rsrc",
			Size:           h.rsrcLen,
			CompressedSize: -1,
			Method:         "BinHex 4.0 (rsrc)",
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}

	sr := io.NewSectionReader(r, h.payloadStart, size-h.payloadStart)
	sbr := newSixBitReader(sr)
	dec := rle90.NewReader(sbr)

	// Skip already-verified binary header.
	if _, err := io.CopyN(io.Discard, dec, h.hdrByteLen); err != nil {
		return fmt.Errorf("binhex: skip header: %w", err)
	}

	dataFork, err := archiveutil.AllocOutput(h.dataLen)
	if err != nil {
		return fmt.Errorf("binhex: data fork: %w", err)
	}
	if h.dataLen > 0 {
		if _, err := io.ReadFull(dec, dataFork); err != nil {
			return fmt.Errorf("binhex: read data fork: %w", err)
		}
	}
	var crcBuf [2]byte
	if _, err := io.ReadFull(dec, crcBuf[:]); err != nil {
		return fmt.Errorf("binhex: read data fork CRC: %w", err)
	}
	wantDataCRC := binary.BigEndian.Uint16(crcBuf[:])
	if got := crc16.ChecksumXMODEM(dataFork); got != wantDataCRC {
		return fmt.Errorf("binhex: data fork CRC-16 mismatch (expected %04X, got %04X)", wantDataCRC, got)
	}

	rsrcFork, err := archiveutil.AllocOutput(h.rsrcLen)
	if err != nil {
		return fmt.Errorf("binhex: resource fork: %w", err)
	}
	if h.rsrcLen > 0 {
		if _, err := io.ReadFull(dec, rsrcFork); err != nil {
			return fmt.Errorf("binhex: read resource fork: %w", err)
		}
	}
	if _, err := io.ReadFull(dec, crcBuf[:]); err != nil {
		return fmt.Errorf("binhex: read resource fork CRC: %w", err)
	}
	wantRsrcCRC := binary.BigEndian.Uint16(crcBuf[:])
	if got := crc16.ChecksumXMODEM(rsrcFork); got != wantRsrcCRC {
		return fmt.Errorf("binhex: resource fork CRC-16 mismatch (expected %04X, got %04X)", wantRsrcCRC, got)
	}

	if h.dataLen > 0 || h.rsrcLen == 0 {
		entry := format.Entry{
			Name:           h.name,
			Size:           h.dataLen,
			CompressedSize: -1,
			Method:         "BinHex 4.0",
			CRC:            uint32(wantDataCRC),
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(dataFork)); err != nil {
			return err
		}
	}
	if h.rsrcLen > 0 {
		entry := format.Entry{
			Name:           h.name + ".rsrc",
			Size:           h.rsrcLen,
			CompressedSize: -1,
			Method:         "BinHex 4.0 (rsrc)",
			CRC:            uint32(wantRsrcCRC),
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(rsrcFork)); err != nil {
			return err
		}
	}
	return nil
}
