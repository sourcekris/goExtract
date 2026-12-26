package blink

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	blinkArcHdrSize    = 18 // "Blink by D.T.S.\0" (16B) + uint16 version
	blinkMemberHdrSize = 22 // 13B name + 1B attr + 4B origSize + 2B date + 2B time
	blinkMaxVersion    = 0x012B

	blinkMethodCPY byte = 0
	blinkMethodRLE byte = 1
	blinkMethodFIN byte = 2
	blinkMethodLZE byte = 3
)

var blinkMagic = []byte("Blink by D.T.S.\x00")

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Javier Gutiérrez Chamorro's BLINK
// (by De Trans Software, .bli) archives, supporting all four compression
// methods: CPY (Store), RLE, FIN (order-2 predictive), and LZE (LZRW1-style).
type Format struct{}

func (f *Format) ID() string           { return "blink" }
func (f *Format) Name() string         { return "BLINK Archive (D.T.S.)" }
func (f *Format) Extensions() []string { return []string{"bli"} }
func (f *Format) Headerless() bool     { return false }

type blinkChunk struct {
	method  byte
	compLen int
	dataOff int64
}

type blinkEntry struct {
	name       string
	attr       byte
	origSize   int64
	compSize   int64
	modTime    time.Time
	chunks     []blinkChunk
	primaryMtd byte
}

func parseArchive(r io.ReaderAt, size int64) ([]blinkEntry, uint16, error) {
	if size < blinkArcHdrSize {
		return nil, 0, fmt.Errorf("blink: archive too small (%d bytes)", size)
	}
	var ahdr [blinkArcHdrSize]byte
	if _, err := r.ReadAt(ahdr[:], 0); err != nil {
		return nil, 0, err
	}
	if !bytes.Equal(ahdr[:16], blinkMagic) {
		return nil, 0, fmt.Errorf("blink: invalid archive signature")
	}
	ver := binary.LittleEndian.Uint16(ahdr[16:18])
	if ver > blinkMaxVersion {
		return nil, 0, fmt.Errorf("blink: unsupported version 0x%04x", ver)
	}

	var entries []blinkEntry
	pos := int64(blinkArcHdrSize)
	var mhdr [blinkMemberHdrSize]byte
	var chdr [3]byte

	for pos < size {
		if pos+blinkMemberHdrSize > size {
			return nil, 0, fmt.Errorf("blink: truncated member header at offset %d", pos)
		}
		if _, err := r.ReadAt(mhdr[:], pos); err != nil {
			return nil, 0, err
		}
		nul := bytes.IndexByte(mhdr[:13], 0)
		if nul <= 0 {
			return nil, 0, fmt.Errorf("blink: invalid member filename at offset %d", pos)
		}
		name := string(mhdr[:nul])
		attr := mhdr[13]
		origSize := int64(binary.LittleEndian.Uint32(mhdr[14:18]))
		dosDate := binary.LittleEndian.Uint16(mhdr[18:20])
		dosTime := binary.LittleEndian.Uint16(mhdr[20:22])
		pos += blinkMemberHdrSize

		var chunks []blinkChunk
		var totalComp int64
		var decoded int64
		var primary byte

		for {
			if pos+3 > size {
				return nil, 0, fmt.Errorf("blink: truncated chunk header for %q at offset %d", name, pos)
			}
			if _, err := r.ReadAt(chdr[:], pos); err != nil {
				return nil, 0, err
			}
			method := chdr[0]
			if method > blinkMethodLZE {
				return nil, 0, fmt.Errorf("blink: invalid compression method %d for %q at offset %d", method, name, pos)
			}
			compLen := int(binary.LittleEndian.Uint16(chdr[1:3]))
			pos += 3
			if pos+int64(compLen) > size {
				return nil, 0, fmt.Errorf("blink: chunk payload exceeds archive bounds for %q", name)
			}
			if len(chunks) == 0 {
				primary = method
			}
			chunks = append(chunks, blinkChunk{
				method:  method,
				compLen: compLen,
				dataOff: pos,
			})
			totalComp += int64(compLen)

			// Compute decoded byte count for this chunk so we know when the member ends.
			switch method {
			case blinkMethodCPY:
				decoded += int64(compLen)
			default:
				cdata := make([]byte, compLen)
				if compLen > 0 {
					if _, err := r.ReadAt(cdata, pos); err != nil {
						return nil, 0, err
					}
				}
				plain, err := decodeChunk(method, cdata)
				if err != nil {
					return nil, 0, fmt.Errorf("blink: decode chunk for %q: %w", name, err)
				}
				decoded += int64(len(plain))
			}
			pos += int64(compLen)

			if decoded >= origSize {
				break
			}
		}

		entries = append(entries, blinkEntry{
			name:       name,
			attr:       attr,
			origSize:   origSize,
			compSize:   totalComp,
			modTime:    archtime.FromDOSParts(dosDate, dosTime),
			chunks:     chunks,
			primaryMtd: primary,
		})
	}

	return entries, ver, nil
}

func decodeChunk(method byte, src []byte) ([]byte, error) {
	switch method {
	case blinkMethodCPY:
		out := make([]byte, len(src))
		copy(out, src)
		return out, nil
	case blinkMethodRLE:
		return decodeRLE(src)
	case blinkMethodFIN:
		return decodeFIN(src)
	case blinkMethodLZE:
		return decodeLZE(src)
	default:
		return nil, fmt.Errorf("unknown method %d", method)
	}
}

// decodeRLE implements BLINK's method-1 RLE decoder (blinkw.exe @ 0x3240):
// escape byte 0xFF followed by <value> <count-1>.
func decodeRLE(src []byte) ([]byte, error) {
	out := make([]byte, 0, len(src)*2)
	for i := 0; i < len(src); {
		b := src[i]
		i++
		if b != 0xFF {
			out = append(out, b)
			continue
		}
		if i+1 >= len(src) {
			return nil, io.ErrUnexpectedEOF
		}
		val := src[i]
		cnt := int(src[i+1]) + 1
		i += 2
		for k := 0; k < cnt; k++ {
			out = append(out, val)
		}
	}
	return out, nil
}

// decodeFIN implements BLINK's method-2 FIN order-2 predictive decoder
// (blinkw.exe @ 0x356C): 32 KiB prediction table initialized to 0x20, indexed
// by (prev2 << 7) ^ prev1, with LSB-first 8-bit hit/miss masks.
func decodeFIN(src []byte) ([]byte, error) {
	if len(src) == 0 {
		return nil, nil
	}
	var table [32768]byte
	for i := range table {
		table[i] = 0x20
	}
	out := make([]byte, 0, len(src)*2)
	ctx1 := 0
	ctx2 := 0
	pos := 0

	for pos < len(src) {
		mask := src[pos]
		pos++
		for bit := uint(0); bit < 8; bit++ {
			idx := (ctx1 << 7) ^ ctx2
			var b byte
			if (mask & (1 << bit)) != 0 {
				b = table[idx]
			} else {
				if pos >= len(src) {
					return out, nil
				}
				b = src[pos]
				pos++
				table[idx] = b
			}
			out = append(out, b)
			ctx1 = ctx2
			ctx2 = int(b)
		}
	}
	return out, nil
}

// decodeLZE implements BLINK's method-3 LZE (LZRW1-style) decoder
// (blinkw.exe @ 0x3B7C): 16-bit LE control words (0=literal, 1=2-byte match
// with 12-bit distance ((b0&0xF0)<<4)|b1 and 4-bit length (b0&0x0F)+1).
func decodeLZE(src []byte) ([]byte, error) {
	out := make([]byte, 0, len(src)*2)
	pos := 0
	var flags uint16
	flagBits := 0

	for pos < len(src) {
		if flagBits == 0 {
			if pos+1 >= len(src) {
				return nil, io.ErrUnexpectedEOF
			}
			flags = binary.LittleEndian.Uint16(src[pos : pos+2])
			pos += 2
			flagBits = 16
		}
		if (flags & 1) == 0 {
			if pos >= len(src) {
				return nil, io.ErrUnexpectedEOF
			}
			out = append(out, src[pos])
			pos++
		} else {
			if pos+1 >= len(src) {
				return nil, io.ErrUnexpectedEOF
			}
			b0 := src[pos]
			b1 := src[pos+1]
			pos += 2
			dist := (int(b0&0xF0) << 4) | int(b1)
			length := int(b0&0x0F) + 1
			if dist == 0 || dist > len(out) {
				return nil, fmt.Errorf("blink: invalid LZE match distance %d at output %d", dist, len(out))
			}
			for k := 0; k < length; k++ {
				out = append(out, out[len(out)-dist])
			}
		}
		flags >>= 1
		flagBits--
	}
	return out, nil
}

func methodName(m byte) string {
	switch m {
	case blinkMethodCPY:
		return "CPY"
	case blinkMethodRLE:
		return "RLE"
	case blinkMethodFIN:
		return "FIN"
	case blinkMethodLZE:
		return "LZE"
	default:
		return fmt.Sprintf("Method %d", m)
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	entries, ver, err := parseArchive(r, size)
	if err != nil || len(entries) == 0 {
		return format.ProbeResult{}
	}
	variant := fmt.Sprintf("BLINK %d.%02d", ver/100, ver%100)
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variant}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	items, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(items))
	for i, it := range items {
		out[i] = format.Entry{
			Name:           it.name,
			Size:           it.origSize,
			CompressedSize: it.compSize,
			ModTime:        it.modTime,
			Method:         methodName(it.primaryMtd),
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	items, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, it := range items {
		fe := format.Entry{
			Name:           it.name,
			Size:           it.origSize,
			CompressedSize: it.compSize,
			ModTime:        it.modTime,
			Method:         methodName(it.primaryMtd),
		}

		initCap, err := archiveutil.CheckOutputSize(it.origSize, 0)
		if err != nil {
			return fmt.Errorf("blink: %q: %w", it.name, err)
		}
		out := make([]byte, 0, initCap)
		for _, ch := range it.chunks {
			cdata := make([]byte, ch.compLen)
			if ch.compLen > 0 {
				if _, err := r.ReadAt(cdata, ch.dataOff); err != nil {
					return fmt.Errorf("blink: read %q: %w", it.name, err)
				}
			}
			plain, err := decodeChunk(ch.method, cdata)
			if err != nil {
				return fmt.Errorf("blink: decompress %q: %w", it.name, err)
			}
			out = append(out, plain...)
		}
		if int64(len(out)) > it.origSize {
			// BLINK's RLE encoder appends 1 stray byte after a trailing run; cap to origSize.
			out = out[:it.origSize]
		}
		if int64(len(out)) != it.origSize {
			return fmt.Errorf("blink: size mismatch for %q (got %d, want %d)", it.name, len(out), it.origSize)
		}
		if err := sink.WriteEntry(fe, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}
