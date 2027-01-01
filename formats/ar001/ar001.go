// Package ar001 implements extraction for Haruhiko Okumura's ar001 archive
// format (stored and -lh4- static Huffman members with CRC-16/IBM-SDLC).
package ar001

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Okumura ar001 archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "ar001" }
func (f *Format) Name() string         { return "Okumura ar001 Archive" }
func (f *Format) Extensions() []string { return []string{"ar", "lzh"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
	method  uint16
	cmprPos int64
	cmprLen int64
	origLen int64
	dataCRC uint16
}

func isPrintableASCII(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < 26 {
		return nil, fmt.Errorf("ar001: file too short")
	}
	var members []member
	pos := int64(0)
	for pos < size {
		if pos+2 > size {
			break
		}
		var lenBuf [2]byte
		if _, err := r.ReadAt(lenBuf[:], pos); err != nil {
			return nil, err
		}
		bhlen := int64(binary.LittleEndian.Uint16(lenBuf[:]))
		if bhlen == 0 {
			break
		}
		if bhlen < 19 || bhlen > 1042 {
			return nil, fmt.Errorf("ar001: invalid basic header size %d at %d", bhlen, pos)
		}
		if pos+2+bhlen+4 > size {
			return nil, fmt.Errorf("ar001: truncated header at %d", pos)
		}
		hdrBuf := make([]byte, bhlen+4)
		if _, err := r.ReadAt(hdrBuf, pos+2); err != nil {
			return nil, err
		}
		method := binary.LittleEndian.Uint16(hdrBuf[0:2])
		if method > 1 {
			return nil, fmt.Errorf("ar001: unsupported method %d", method)
		}
		fileType := hdrBuf[2]
		if fileType != 0 {
			return nil, fmt.Errorf("ar001: unsupported file type %d", fileType)
		}
		// Bytes [3..8]: 5-byte archive-add timestamp.
		cmprLen := int64(binary.LittleEndian.Uint32(hdrBuf[8:12]))
		origLen := int64(binary.LittleEndian.Uint32(hdrBuf[12:16]))
		dataCRC := binary.LittleEndian.Uint16(hdrBuf[16:18])
		fnlen := bhlen - 18
		nameBytes := hdrBuf[18 : 18+fnlen]
		if !isPrintableASCII(nameBytes) {
			return nil, fmt.Errorf("ar001: non-ASCII filename")
		}
		hdrCRC := binary.LittleEndian.Uint16(hdrBuf[bhlen : bhlen+2])
		if got := crc16.ChecksumX25(hdrBuf[:bhlen]); got != hdrCRC {
			return nil, fmt.Errorf("ar001: header CRC mismatch (got 0x%04x, want 0x%04x)", got, hdrCRC)
		}
		extHdrLen := binary.LittleEndian.Uint16(hdrBuf[bhlen+2 : bhlen+4])
		if extHdrLen != 0 {
			return nil, fmt.Errorf("ar001: extended headers not supported")
		}

		dataPos := pos + 2 + bhlen + 4
		if dataPos+cmprLen > size {
			return nil, fmt.Errorf("ar001: truncated member data at %d", dataPos)
		}
		if _, err := archiveutil.CheckOutputSize(origLen, 0); err != nil {
			return nil, fmt.Errorf("ar001: %w", err)
		}
		members = append(members, member{
			name:    string(nameBytes),
			method:  method,
			cmprPos: dataPos,
			cmprLen: cmprLen,
			origLen: origLen,
			dataCRC: dataCRC,
		})
		pos = dataPos + cmprLen
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("ar001: no members found")
	}
	return members, nil
}

func methodName(m uint16) string {
	if m == 0 {
		return "Store"
	}
	return "LH4"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origLen,
			CompressedSize: m.cmprLen,
			Method:         methodName(m.method),
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		var out []byte
		switch m.method {
		case 0:
			if m.cmprLen != m.origLen {
				return fmt.Errorf("ar001: %q: stored length mismatch", m.name)
			}
			var err error
			out, err = archiveutil.ReadSlice(r, size, m.cmprPos, m.cmprLen)
			if err != nil {
				return err
			}
		case 1:
			var buf bytes.Buffer
			if m.origLen > 0 {
				src := io.NewSectionReader(r, m.cmprPos, m.cmprLen)
				if err := lzhuf.DecodeLH5x(src, &buf, m.origLen, lzhuf.VariantLH4, ' ', false); err != nil {
					return fmt.Errorf("ar001: %q: %w", m.name, err)
				}
			}
			out = buf.Bytes()
			if int64(len(out)) != m.origLen {
				return fmt.Errorf("ar001: %q: decoded %d bytes, want %d", m.name, len(out), m.origLen)
			}
		default:
			return fmt.Errorf("ar001: %q: unsupported method %d", m.name, m.method)
		}
		if got := crc16.ChecksumX25(out); got != m.dataCRC {
			return fmt.Errorf("ar001: %q: CRC mismatch (got 0x%04x, want 0x%04x)", m.name, got, m.dataCRC)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           int64(len(out)),
			CompressedSize: m.cmprLen,
			Method:         methodName(m.method),
		}, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}
