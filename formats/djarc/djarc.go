// Package djarc implements native extraction for DJarc (.dja) multi-file
// archives and standalone DJcomp compressed streams (used by Merit Software /
// Polarware DOS titles such as Electric Crayon), supporting Store and
// 9..12-bit LSB-first GIF-style LZW (256=Clear, 257=EOI).
package djarc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magicArc       = "DJarc \x00\x00"
	magicComp      = "DJcomp\x00\x00"
	arcHeaderSize  = 10 // 8-byte magic + uint16 count
	arcDirEntrySz  = 21 // uint32 offset + uint32 size + char[13] name
	compHeaderSize = 32 // 8-byte magic + char[14] name + uint16 method + uint32 origSize + uint32 flags

	methodStore = 0
	methodLZW   = 1

	lzwMinBits   = 9
	lzwMaxBits   = 12
	lzwMaxCodes  = 1 << lzwMaxBits // 4096
	lzwCodeClear = 256
	lzwCodeEOI   = 257
	lzwFirstDyn  = 258
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for DJarc (.dja) and standalone DJcomp files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "djarc" }
func (f *Format) Name() string         { return "DJarc / DJcomp Archive" }
func (f *Format) Extensions() []string { return []string{"dja", "djc"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name       string
	method     uint16
	origSize   int64
	compSize   int64
	payloadOff int64
}

func parseDJComp(r io.ReaderAt, size, baseOff, entrySize int64, fallbackName string) (member, error) {
	if entrySize < compHeaderSize || baseOff < 0 || baseOff+entrySize > size {
		return member{}, fmt.Errorf("djarc: truncated DJcomp header at %d", baseOff)
	}
	var hdr [compHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], baseOff); err != nil {
		return member{}, err
	}
	if string(hdr[0:8]) != magicComp {
		return member{}, fmt.Errorf("djarc: missing DJcomp magic at %d", baseOff)
	}

	name, err := archiveutil.CleanName(hdr[8:22])
	if err != nil {
		if fallbackName != "" {
			name = fallbackName
		} else {
			return member{}, fmt.Errorf("djarc: invalid DJcomp filename: %w", err)
		}
	}
	method := binary.LittleEndian.Uint16(hdr[22:24])
	if method != methodStore && method != methodLZW {
		return member{}, fmt.Errorf("djarc: unsupported DJcomp method %d", method)
	}
	origSize := int64(binary.LittleEndian.Uint32(hdr[24:28]))
	if _, err := archiveutil.CheckOutputSize(origSize, 0); err != nil {
		return member{}, fmt.Errorf("djarc: invalid origSize %d: %w", origSize, err)
	}
	payloadSize := entrySize - compHeaderSize
	if method == methodStore && origSize > payloadSize {
		return member{}, fmt.Errorf("djarc: stored DJcomp entry truncated (%d > %d)", origSize, payloadSize)
	}
	return member{
		name:       name,
		method:     method,
		origSize:   origSize,
		compSize:   payloadSize,
		payloadOff: baseOff + compHeaderSize,
	}, nil
}

func parseArchive(r io.ReaderAt, size int64) ([]member, string, error) {
	if size < arcHeaderSize {
		return nil, "", fmt.Errorf("djarc: file too short (%d bytes)", size)
	}
	var magic [8]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return nil, "", err
	}

	// Standalone DJcomp stream.
	if string(magic[:]) == magicComp {
		m, err := parseDJComp(r, size, 0, size, "")
		if err != nil {
			return nil, "", err
		}
		return []member{m}, "DJcomp", nil
	}

	if string(magic[:]) != magicArc {
		return nil, "", fmt.Errorf("djarc: invalid magic %q", string(magic[:]))
	}
	var cntBuf [2]byte
	if _, err := r.ReadAt(cntBuf[:], 8); err != nil {
		return nil, "", err
	}
	count := int(binary.LittleEndian.Uint16(cntBuf[:]))
	if count == 0 {
		return nil, "", fmt.Errorf("djarc: archive contains 0 entries")
	}
	dirSize := int64(count) * arcDirEntrySz
	dirEnd := int64(arcHeaderSize) + dirSize
	if dirEnd > size {
		return nil, "", fmt.Errorf("djarc: directory table (%d bytes) exceeds archive size %d", dirSize, size)
	}

	dirBuf, err := archiveutil.ReadSlice(r, size, arcHeaderSize, dirSize)
	if err != nil {
		return nil, "", err
	}

	members := make([]member, 0, count)
	for i := 0; i < count; i++ {
		ent := dirBuf[i*arcDirEntrySz : (i+1)*arcDirEntrySz]
		eOff := int64(binary.LittleEndian.Uint32(ent[0:4]))
		eSize := int64(binary.LittleEndian.Uint32(ent[4:8]))
		if eOff < dirEnd || eSize < 0 || eOff+eSize > size {
			return nil, "", fmt.Errorf("djarc: entry %d range [%d..%d) out of bounds", i, eOff, eOff+eSize)
		}
		dirName, err := archiveutil.CleanName(ent[8:21])
		if err != nil {
			return nil, "", fmt.Errorf("djarc: entry %d invalid name: %w", i, err)
		}

		// Inspect whether the entry is wrapped in a DJcomp header or stored raw.
		if eSize >= compHeaderSize {
			var subMagic [8]byte
			if _, err := r.ReadAt(subMagic[:], eOff); err != nil {
				return nil, "", err
			}
			if string(subMagic[:]) == magicComp {
				m, err := parseDJComp(r, size, eOff, eSize, dirName)
				if err != nil {
					return nil, "", fmt.Errorf("djarc: entry %d (%s): %w", i, dirName, err)
				}
				members = append(members, m)
				continue
			}
		}

		if _, err := archiveutil.CheckOutputSize(eSize, 0); err != nil {
			return nil, "", err
		}
		members = append(members, member{
			name:       dirName,
			method:     methodStore,
			origSize:   eSize,
			compSize:   eSize,
			payloadOff: eOff,
		})
	}
	return members, "DJarc", nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	members, variant, err := parseArchive(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(members))
	for _, m := range members {
		meth := "Store"
		if m.method == methodLZW {
			meth = "LZW-12"
		}
		entries = append(entries, format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			Method:         meth,
		})
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.origSize > 0 {
			if _, err := archiveutil.CheckOutputSize(m.origSize, 0); err != nil {
				return fmt.Errorf("djarc: %s: %w", m.name, err)
			}
		}

		var out []byte
		switch m.method {
		case methodStore:
			if m.origSize > 0 {
				out, err = archiveutil.ReadSlice(r, size, m.payloadOff, m.origSize)
				if err != nil {
					return fmt.Errorf("djarc: %s: %w", m.name, err)
				}
			}
		case methodLZW:
			raw, err := archiveutil.ReadSlice(r, size, m.payloadOff, m.compSize)
			if err != nil {
				return fmt.Errorf("djarc: %s: %w", m.name, err)
			}
			out, err = decompressDJLZW(raw, int(m.origSize))
			if err != nil {
				return fmt.Errorf("djarc: %s: %w", m.name, err)
			}
		default:
			return fmt.Errorf("djarc: %s: unsupported method %d", m.name, m.method)
		}

		meth := "Store"
		if m.method == methodLZW {
			meth = "LZW-12"
		}
		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(out)),
			CompressedSize: m.compSize,
			Method:         meth,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}

// decompressDJLZW decodes DJcomp's 9..12-bit LSB-first LZW stream
// (256 = Clear, 257 = EOI, 258 = first dynamic code, late bit-width increment).
func decompressDJLZW(src []byte, origSize int) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	out, err := archiveutil.AllocOutput(int64(origSize))
	if err != nil {
		return nil, err
	}

	var prefix [lzwMaxCodes]uint16
	var suffix [lzwMaxCodes]byte
	var stack [lzwMaxCodes]byte
	for i := 0; i < 256; i++ {
		suffix[i] = byte(i)
	}

	codeBits := lzwMinBits
	nextCode := lzwFirstDyn
	havePrev := false
	var prevCode uint16
	var firstChar byte

	var bitBuf uint32
	nBits := 0
	srcPos := 0
	outPos := 0

	readCode := func() (uint16, bool) {
		for nBits < codeBits {
			if srcPos >= len(src) {
				return 0, false
			}
			bitBuf |= uint32(src[srcPos]) << uint(nBits)
			srcPos++
			nBits += 8
		}
		code := uint16(bitBuf & ((uint32(1) << uint(codeBits)) - 1))
		bitBuf >>= uint(codeBits)
		nBits -= codeBits
		return code, true
	}

	for {
		code, ok := readCode()
		if !ok {
			if outPos == origSize {
				return out, nil
			}
			return nil, fmt.Errorf("unexpected EOF in DJcomp LZW stream at %d/%d", outPos, origSize)
		}

		if code == lzwCodeClear {
			codeBits = lzwMinBits
			nextCode = lzwFirstDyn
			havePrev = false
			continue
		}
		if code == lzwCodeEOI {
			if outPos != origSize {
				return nil, fmt.Errorf("DJcomp EOI at %d/%d", outPos, origSize)
			}
			return out, nil
		}

		if !havePrev {
			if code >= 256 {
				return nil, fmt.Errorf("first DJcomp LZW code %d is not a literal", code)
			}
			if outPos >= origSize {
				return nil, fmt.Errorf("DJcomp output exceeds declared size %d", origSize)
			}
			out[outPos] = byte(code)
			outPos++
			prevCode = code
			firstChar = byte(code)
			havePrev = true
			continue
		}

		sp := 0
		cur := code
		if int(cur) == nextCode {
			stack[sp] = firstChar
			sp++
			cur = prevCode
		} else if int(cur) > nextCode || int(cur) >= lzwMaxCodes {
			return nil, fmt.Errorf("invalid DJcomp LZW code %d (nextCode=%d)", code, nextCode)
		}

		for cur >= 256 {
			if sp >= lzwMaxCodes-1 {
				return nil, fmt.Errorf("DJcomp LZW cycle at code %d", code)
			}
			stack[sp] = suffix[cur]
			sp++
			cur = prefix[cur]
		}
		firstChar = byte(cur)
		stack[sp] = firstChar
		sp++

		if outPos+sp > origSize {
			return nil, fmt.Errorf("DJcomp output exceeds declared size (%d > %d)", outPos+sp, origSize)
		}
		for sp > 0 {
			sp--
			out[outPos] = stack[sp]
			outPos++
		}

		if nextCode < lzwMaxCodes {
			prefix[nextCode] = prevCode
			suffix[nextCode] = firstChar
			nextCode++
			if nextCode >= (1<<uint(codeBits)) && codeBits < lzwMaxBits {
				codeBits++
			}
		}
		prevCode = code
	}
}
