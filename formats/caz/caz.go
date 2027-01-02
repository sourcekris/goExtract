package caz

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	cazClassicShortHdr = 10
	cazClassicFullHdr  = 20

	cazXPMaxName    = 255
	cazXPMaxFields  = 200
	cazXPMaxTrailer = 20
	cazXPChunkRecSz = 10
	cazXPMaxPlain   = 256 * 1024 * 1024

	cazXPIFMT  = 0170000
	cazXPIFDIR = 0040000
)

var (
	cazClassicMagic = [8]byte{0x0D, 0x0A, 0x1A, 'C', 'A', 'Z', 'I', 'P'}
	cazXPMagic      = [6]byte{'C', 'A', 'Z', 'I', 'P', 0x04}
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Computer Associates' CAZIPXP
// ("CAZIP\x04", text-framed multi-member archive using chunked Unix compress
// .Z LZW or verbatim storage) and CAZIP Classic ("\r\n\x1aCAZIP", single-stream
// PKWARE DCL Implode with IEEE CRC-32 verification).
type Format struct{}

func (f *Format) ID() string           { return "caz" }
func (f *Format) Name() string         { return "CAZIP / CAZIPXP Archive" }
func (f *Format) Extensions() []string { return []string{"caz"} }
func (f *Format) Headerless() bool     { return false }

type cazChunk struct {
	off  int64
	size int64
	raw  bool
}

type cazMember struct {
	name      string
	origSize  int64
	compSize  int64
	modTime   time.Time
	isDir     bool
	isClassic bool
	method    string
	crc32     uint32
	hasCRC    bool
	dataOff   int64
	chunks    []cazChunk
}

type parsedCAZ struct {
	variant string
	members []cazMember
}

func scanForByte(r io.ReaderAt, total, start int64, target byte, maxLen int64) (int64, bool) {
	if start < 0 || start >= total {
		return 0, false
	}
	stop := start + maxLen
	if stop > total {
		stop = total
	}
	var buf [64]byte
	pos := start
	for pos < stop {
		n := stop - pos
		if n > int64(len(buf)) {
			n = int64(len(buf))
		}
		if _, err := r.ReadAt(buf[:n], pos); err != nil {
			return 0, false
		}
		for i := int64(0); i < n; i++ {
			if buf[i] == target {
				return pos + i, true
			}
		}
		pos += n
	}
	return 0, false
}

func parseUintFields(text []byte, count int) ([]uint64, bool) {
	fields := strings.Fields(string(text))
	if len(fields) != count {
		return nil, false
	}
	vals := make([]uint64, count)
	for i, s := range fields {
		for j := 0; j < len(s); j++ {
			if s[j] < '0' || s[j] > '9' {
				return nil, false
			}
		}
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return nil, false
		}
		vals[i] = v
	}
	return vals, true
}

func classicDefaultName(origName string) string {
	base := path.Base(strings.ReplaceAll(origName, "\\", "/"))
	if base == "" || base == "." || base == "/" {
		return "cazip.bin"
	}
	if strings.HasSuffix(strings.ToLower(base), ".caz") && len(base) > 4 {
		return base[:len(base)-4]
	}
	if strings.HasSuffix(base, "_") && len(base) > 1 {
		return base[:len(base)-1]
	}
	return base + ".out"
}

func parseClassic(r io.ReaderAt, size int64, origName string) (*parsedCAZ, error) {
	if size <= cazClassicShortHdr+2 {
		return nil, errors.New("caz: too small for classic CAZIP")
	}
	var hdr [cazClassicFullHdr + 2]byte
	readLen := len(hdr)
	if int64(readLen) > size {
		readLen = int(size)
	}
	if _, err := r.ReadAt(hdr[:readLen], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[:8], cazClassicMagic[:]) {
		return nil, errors.New("caz: invalid classic magic")
	}
	if hdr[8] < '0' || hdr[8] > '9' || hdr[9] < '0' || hdr[9] > '9' {
		return nil, errors.New("caz: invalid classic version")
	}
	shortHdr := hdr[8] == '1' && hdr[9] == '0'
	hdrSize := int64(cazClassicFullHdr)
	var wantCRC uint32
	if shortHdr {
		hdrSize = cazClassicShortHdr
	} else {
		if size <= cazClassicFullHdr+2 {
			return nil, errors.New("caz: truncated classic v33 header")
		}
		if binary.LittleEndian.Uint16(hdr[10:12]) != 1 {
			return nil, errors.New("caz: unexpected classic header field at +10")
		}
		flavour := binary.LittleEndian.Uint16(hdr[12:14])
		if flavour != 1 && flavour != 2 {
			return nil, fmt.Errorf("caz: unsupported classic flavour %d", flavour)
		}
		if hdr[18] != 0 || hdr[19] != 0 {
			return nil, errors.New("caz: unexpected classic header trailer bytes")
		}
		wantCRC = binary.LittleEndian.Uint32(hdr[14:18])
	}
	litMode := hdr[hdrSize]
	dictBits := hdr[hdrSize+1]
	if litMode > 1 || dictBits < 4 || dictBits > 6 {
		return nil, errors.New("caz: invalid DCL preamble")
	}

	return &parsedCAZ{
		variant: fmt.Sprintf("CAZIP %c.%c", hdr[8], hdr[9]),
		members: []cazMember{{
			name:      classicDefaultName(origName),
			origSize:  -1,
			compSize:  size - hdrSize,
			isClassic: true,
			method:    fmt.Sprintf("DCL-Implode(%dK)", 1<<(dictBits-4)),
			crc32:     wantCRC,
			hasCRC:    !shortHdr,
			dataOff:   hdrSize,
		}},
	}, nil
}

func readXPChunks(r io.ReaderAt, size int64, cursor *int64, firstSize int64) ([]cazChunk, error) {
	pos := *cursor
	if firstSize < 0 || firstSize > size-pos {
		return nil, errors.New("caz: first chunk exceeds archive bounds")
	}
	chunks := []cazChunk{{off: pos, size: firstSize}}
	pos += firstSize

	for size-pos >= cazXPChunkRecSz {
		var rec [cazXPChunkRecSz]byte
		if _, err := r.ReadAt(rec[:], pos); err != nil {
			return nil, err
		}
		nul := bytes.IndexByte(rec[:], 0)
		if nul <= 0 {
			break
		}
		if !bytes.ContainsRune(rec[:nul], ' ') {
			break
		}
		vals, ok := parseUintFields(rec[:nul], 2)
		if !ok || vals[1] > 3 {
			break
		}
		// Remaining bytes after NUL in the 10-byte chunk record must be 0.
		for i := nul; i < cazXPChunkRecSz; i++ {
			if rec[i] != 0 {
				return nil, errors.New("caz: non-zero padding in chunk record")
			}
		}
		pos += cazXPChunkRecSz
		if vals[0] > uint64(size-pos) {
			return nil, errors.New("caz: chunk exceeds archive bounds")
		}
		chSize := int64(vals[0])
		chunks = append(chunks, cazChunk{off: pos, size: chSize, raw: (vals[1] & 2) != 0})
		pos += chSize
		if (vals[1] & 1) == 0 {
			break
		}
	}
	*cursor = pos
	return chunks, nil
}

func parseXP(r io.ReaderAt, size int64) (*parsedCAZ, error) {
	if size < 16 {
		return nil, errors.New("caz: archive too small for CAZIPXP")
	}
	var sig [6]byte
	if _, err := r.ReadAt(sig[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(sig[:], cazXPMagic[:]) {
		return nil, errors.New("caz: invalid CAZIPXP magic")
	}

	// Skip archive header fields + archive trailer number.
	pos, ok := scanForByte(r, size, 6, 0x00, cazXPMaxFields)
	if !ok {
		return nil, errors.New("caz: unterminated archive header")
	}
	pos, ok = scanForByte(r, size, pos+1, 0x00, cazXPMaxTrailer)
	if !ok {
		return nil, errors.New("caz: unterminated archive trailer")
	}
	cursor := pos + 1

	var members []cazMember
	for cursor < size {
		// 1-byte per-member separator/flag before filename.
		cursor++
		if cursor >= size {
			return nil, errors.New("caz: truncated member record")
		}
		nameEnd, ok := scanForByte(r, size, cursor, 0x04, cazXPMaxName)
		if !ok || nameEnd == cursor {
			return nil, errors.New("caz: invalid member name framing")
		}
		nameBuf := make([]byte, nameEnd-cursor)
		if _, err := r.ReadAt(nameBuf, cursor); err != nil {
			return nil, err
		}
		cursor = nameEnd + 1

		fieldEnd, ok := scanForByte(r, size, cursor, 0x00, cazXPMaxFields)
		if !ok || fieldEnd == cursor {
			return nil, errors.New("caz: invalid member field framing")
		}
		fieldBuf := make([]byte, fieldEnd-cursor)
		if _, err := r.ReadAt(fieldBuf, cursor); err != nil {
			return nil, err
		}
		vals, ok := parseUintFields(fieldBuf, 8)
		if !ok {
			return nil, errors.New("caz: malformed member metadata fields")
		}
		cursor = fieldEnd + 1

		if vals[2] > cazXPMaxPlain || vals[6] > uint64(size-cursor) {
			return nil, errors.New("caz: member size out of bounds")
		}
		dataStart := cursor
		chunks, err := readXPChunks(r, size, &cursor, int64(vals[6]))
		if err != nil {
			return nil, err
		}

		cleanName := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(string(nameBuf)), "\\", "/"), "/")
		if cleanName == "" {
			return nil, errors.New("caz: empty member name")
		}
		mode := uint32(vals[0])
		isDir := (mode & cazXPIFMT) == cazXPIFDIR
		origSize := int64(vals[2])
		compSize := cursor - dataStart

		method := "Compress"
		if len(chunks) == 1 && chunks[0].size == 0 {
			method = "Store"
		} else if len(chunks) == 1 {
			var probe [3]byte
			n := 3
			if chunks[0].size < 3 {
				n = int(chunks[0].size)
			}
			if _, err := r.ReadAt(probe[:n], chunks[0].off); err != nil {
				return nil, err
			}
			if n < 3 || probe[0] != 0x1F || probe[1] != 0x9D {
				if chunks[0].size != origSize {
					return nil, fmt.Errorf("caz: stored member %q size mismatch (%d != %d)", cleanName, chunks[0].size, origSize)
				}
				method = "Store"
			}
		}

		var modTime time.Time
		if vals[4] > 0 {
			modTime = time.Unix(int64(vals[4]), 0).UTC()
		}

		members = append(members, cazMember{
			name:     cleanName,
			origSize: origSize,
			compSize: compSize,
			modTime:  modTime,
			isDir:    isDir,
			method:   method,
			dataOff:  dataStart,
			chunks:   chunks,
		})

		if cursor == size {
			break
		}
		// Member closing checksum/delimiter before next member.
		trEnd, ok := scanForByte(r, size, cursor, 0x00, cazXPMaxTrailer)
		if !ok {
			return nil, errors.New("caz: unterminated member trailer")
		}
		cursor = trEnd + 1
	}

	if len(members) == 0 || cursor != size {
		return nil, errors.New("caz: no members or trailing garbage")
	}
	return &parsedCAZ{variant: "CAZIPXP", members: members}, nil
}

func parseCAZ(r io.ReaderAt, size int64, origName string) (*parsedCAZ, error) {
	if arc, err := parseClassic(r, size, origName); err == nil {
		return arc, nil
	}
	return parseXP(r, size)
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	arc, err := parseCAZ(r, size, "")
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    arc.variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseCAZ(r, size, opts.OriginalName)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(arc.members))
	for _, m := range arc.members {
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         m.method,
			CRC:            m.crc32,
			HasCRC:         m.hasCRC,
			IsDir:          m.isDir,
		})
	}
	return out, nil
}

func decodeUnixCompressChunk(r io.ReaderAt, ch cazChunk, dst *bytes.Buffer) error {
	if ch.size < 3 {
		return fmt.Errorf("caz: compressed chunk too short (%d bytes)", ch.size)
	}
	var hdr [3]byte
	if _, err := r.ReadAt(hdr[:], ch.off); err != nil {
		return err
	}
	if hdr[0] != 0x1F || hdr[1] != 0x9D {
		return fmt.Errorf("caz: invalid Unix compress chunk magic 0x%02X%02X", hdr[0], hdr[1])
	}
	flags := hdr[2]
	if (flags & 0x60) != 0 {
		return fmt.Errorf("caz: invalid Unix compress flags 0x%02X", flags)
	}
	maxBits := int(flags & 0x1F)
	if maxBits < 9 || maxBits > 16 {
		return fmt.Errorf("caz: invalid Unix compress bit width %d", maxBits)
	}
	blockMode := (flags & 0x80) != 0
	cfg := lzwstd.UnixCompressConfig(maxBits, -1)
	if !blockMode {
		cfg.BlockMode = false
		cfg.ClearCode = -1
		cfg.FirstDynCode = 256
	}
	sr := io.NewSectionReader(r, ch.off+3, ch.size-3)
	return lzwstd.Decode(sr, dst, cfg)
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	arc, err := parseCAZ(r, size, opts.OriginalName)
	if err != nil {
		return err
	}
	for _, m := range arc.members {
		if m.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    m.name,
				ModTime: m.modTime,
				Method:  m.method,
				IsDir:   true,
			}, nil); err != nil {
				return err
			}
			continue
		}

		var data []byte
		if m.isClassic {
			sr := io.NewSectionReader(r, m.dataOff, m.compSize)
			dr, err := dcl.NewReader(sr)
			if err != nil {
				return fmt.Errorf("caz: classic DCL init: %w", err)
			}
			data, err = io.ReadAll(io.LimitReader(dr, cazXPMaxPlain+1))
			if err != nil {
				return fmt.Errorf("caz: classic DCL decode: %w", err)
			}
			if int64(len(data)) > cazXPMaxPlain {
				return fmt.Errorf("caz: classic DCL member %q exceeds safety limit (%d bytes)", m.name, cazXPMaxPlain)
			}
			if m.hasCRC {
				if got := crc32.ChecksumIEEE(data); got != m.crc32 {
					return fmt.Errorf("caz: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", m.name, got, m.crc32)
				}
			}
		} else if m.method == "Store" {
			data, err = archiveutil.ReadSlice(r, size, m.chunks[0].off, m.origSize)
			if err != nil {
				return fmt.Errorf("caz: read stored %s: %w", m.name, err)
			}
		} else {
			capHint, err := archiveutil.CheckOutputSize(m.origSize, 0)
			if err != nil {
				return fmt.Errorf("caz: %s: %w", m.name, err)
			}
			var buf bytes.Buffer
			buf.Grow(capHint)
			for _, ch := range m.chunks {
				if ch.raw {
					rawBuf, err := archiveutil.ReadSlice(r, size, ch.off, ch.size)
					if err != nil {
						return fmt.Errorf("caz: read raw chunk %s: %w", m.name, err)
					}
					buf.Write(rawBuf)
					continue
				}
				if err := decodeUnixCompressChunk(r, ch, &buf); err != nil {
					return fmt.Errorf("caz: decode %s: %w", m.name, err)
				}
			}
			data = buf.Bytes()
			if int64(len(data)) != m.origSize {
				return fmt.Errorf("caz: %s decoded length %d != expected %d", m.name, len(data), m.origSize)
			}
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(data)),
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         m.method,
			CRC:            m.crc32,
			HasCRC:         m.hasCRC,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
