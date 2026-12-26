package xp3

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"time"
	"unicode/utf16"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

var xp3Magic = []byte{0x58, 0x50, 0x33, 0x0D, 0x0A, 0x20, 0x0A, 0x1A, 0x8B, 0x67, 0x01}

const (
	maxXP3IndexBytes = 64 << 20
	maxXP3Files      = 100000
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for KiriKiri / TVP XP3 (.xp3) archives,
// supporting raw and zlib-compressed index tables, multi-segment Store & Zlib
// entries, Windows FILETIME timestamps, and Adler-32 checksum verification.
type Format struct{}

func (f *Format) ID() string           { return "xp3" }
func (f *Format) Name() string         { return "KiriKiri XP3" }
func (f *Format) Extensions() []string { return []string{"xp3"} }
func (f *Format) Headerless() bool     { return false }

type xp3Seg struct {
	compressed bool
	offset     int64
	origSize   int64
	packSize   int64
}

type xp3File struct {
	name       string
	encrypted  bool
	origSize   int64
	packSize   int64
	modTime    time.Time
	hasAdler   bool
	adler32    uint32
	segments   []xp3Seg
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(u16))
}

func parseXP3(r io.ReaderAt, size int64) ([]xp3File, error) {
	if size < 20 {
		return nil, errors.New("xp3: file too small")
	}
	var hdr [19]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[0:11], xp3Magic) {
		return nil, errors.New("xp3: invalid magic")
	}

	idxOff := int64(binary.LittleEndian.Uint64(hdr[11:19]))
	// XP3 v2 extended header when initial offset points directly to offset 0x17 (23).
	if idxOff == 0x17 && size >= 40 {
		var ext [21]byte
		if _, err := r.ReadAt(ext[:], 19); err == nil && ext[4] == 0x80 {
			idxOff = int64(binary.LittleEndian.Uint64(ext[13:21]))
		}
	}
	if idxOff < 19 || idxOff+9 > size {
		return nil, fmt.Errorf("xp3: index offset %d out of bounds", idxOff)
	}

	var flagBuf [1]byte
	if _, err := r.ReadAt(flagBuf[:], idxOff); err != nil {
		return nil, err
	}
	flag := flagBuf[0]

	var indexBytes []byte
	switch flag & 0x07 {
	case 0: // uncompressed index
		var szBuf [8]byte
		if _, err := r.ReadAt(szBuf[:], idxOff+1); err != nil {
			return nil, err
		}
		idxSize := int64(binary.LittleEndian.Uint64(szBuf[:]))
		if idxSize <= 0 || idxSize > maxXP3IndexBytes {
			return nil, fmt.Errorf("xp3: invalid index size %d", idxSize)
		}
		var err error
		indexBytes, err = archiveutil.ReadSlice(r, size, idxOff+9, idxSize)
		if err != nil {
			return nil, err
		}
	case 1: // zlib-compressed index
		if idxOff+17 > size {
			return nil, errors.New("xp3: truncated compressed index header")
		}
		var szBuf [16]byte
		if _, err := r.ReadAt(szBuf[:], idxOff+1); err != nil {
			return nil, err
		}
		packSz := int64(binary.LittleEndian.Uint64(szBuf[0:8]))
		origSz := int64(binary.LittleEndian.Uint64(szBuf[8:16]))
		if origSz <= 0 || origSz > maxXP3IndexBytes {
			return nil, fmt.Errorf("xp3: invalid uncompressed index size %d", origSz)
		}
		rawIdx, err := archiveutil.ReadSlice(r, size, idxOff+17, packSz)
		if err != nil {
			return nil, err
		}
		zr, err := zlib.NewReader(bytes.NewReader(rawIdx))
		if err != nil {
			return nil, fmt.Errorf("xp3: index zlib open: %w", err)
		}
		indexBytes, err = archiveutil.AllocOutput(origSz)
		if err != nil {
			_ = zr.Close()
			return nil, err
		}
		if _, err := io.ReadFull(zr, indexBytes); err != nil {
			_ = zr.Close()
			return nil, fmt.Errorf("xp3: index zlib read: %w", err)
		}
		_ = zr.Close()
	default:
		return nil, fmt.Errorf("xp3: unsupported index flag 0x%02X", flag)
	}

	var files []xp3File
	pos := 0
	for pos+12 <= len(indexBytes) && len(files) < maxXP3Files {
		tag := string(indexBytes[pos : pos+4])
		cLen := int64(binary.LittleEndian.Uint64(indexBytes[pos+4 : pos+12]))
		pos += 12
		if cLen < 0 || cLen > int64(len(indexBytes)-pos) {
			return nil, fmt.Errorf("xp3: chunk %q exceeds index bounds", tag)
		}
		body := indexBytes[pos : pos+int(cLen)]
		pos += int(cLen)

		if tag != "File" {
			continue
		}

		var xf xp3File
		hasInfo := false
		sp := 0
		for sp+12 <= len(body) {
			subTag := string(body[sp : sp+4])
			subLen := int64(binary.LittleEndian.Uint64(body[sp+4 : sp+12]))
			sp += 12
			if subLen < 0 || subLen > int64(len(body)-sp) {
				return nil, fmt.Errorf("xp3: sub-chunk %q exceeds File bounds", subTag)
			}
			sb := body[sp : sp+int(subLen)]
			sp += int(subLen)

			switch subTag {
			case "info":
				if len(sb) < 22 {
					return nil, errors.New("xp3: truncated info sub-chunk")
				}
				flags := binary.LittleEndian.Uint32(sb[0:4])
				xf.encrypted = (flags & 0x80000000) != 0
				xf.origSize = int64(binary.LittleEndian.Uint64(sb[4:12]))
				xf.packSize = int64(binary.LittleEndian.Uint64(sb[12:20]))
				nameChars := int(binary.LittleEndian.Uint16(sb[20:22]))
				if 22+nameChars*2 > len(sb) {
					return nil, errors.New("xp3: truncated UTF-16 filename in info")
				}
				xf.name = archiveutil.NormalizePath(decodeUTF16LE(sb[22 : 22+nameChars*2]))
				if xf.name == "" {
					xf.name = fmt.Sprintf("file_%04d", len(files))
				}
				hasInfo = true

			case "segm":
				if len(sb)%28 != 0 {
					return nil, errors.New("xp3: misaligned segm sub-chunk")
				}
				for off := 0; off < len(sb); off += 28 {
					segFlags := binary.LittleEndian.Uint32(sb[off : off+4])
					segOff := int64(binary.LittleEndian.Uint64(sb[off+4 : off+12]))
					segOrig := int64(binary.LittleEndian.Uint64(sb[off+12 : off+20]))
					segPack := int64(binary.LittleEndian.Uint64(sb[off+20 : off+28]))
					if segOff < 0 || segPack < 0 || segOff > size || segPack > size-segOff {
						return nil, errors.New("xp3: segment out of bounds")
					}
					xf.segments = append(xf.segments, xp3Seg{
						compressed: (segFlags & 0x07) != 0,
						offset:     segOff,
						origSize:   segOrig,
						packSize:   segPack,
					})
				}

			case "adlr":
				if len(sb) >= 4 {
					xf.adler32 = binary.LittleEndian.Uint32(sb[0:4])
					xf.hasAdler = true
				}

			case "time":
				if len(sb) >= 8 {
					ft := int64(binary.LittleEndian.Uint64(sb[0:8]))
					xf.modTime = archtime.FromWinFiletime(ft)
				}
			}
		}

		if hasInfo {
			if _, err := archiveutil.CheckOutputSize(xf.origSize, 0); err != nil {
				return nil, fmt.Errorf("xp3: %w", err)
			}
			files = append(files, xf)
		}
	}

	if len(files) == 0 {
		return nil, errors.New("xp3: no files found in index")
	}
	return files, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseXP3(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "XP3"}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	files, err := parseXP3(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(files))
	for i, xf := range files {
		m := "Store"
		for _, s := range xf.segments {
			if s.compressed {
				m = "Zlib"
				break
			}
		}
		out[i] = format.Entry{
			Name:           xf.name,
			Size:           xf.origSize,
			CompressedSize: xf.packSize,
			ModTime:        xf.modTime,
			Method:         m,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	files, err := parseXP3(r, size)
	if err != nil {
		return err
	}
	for _, xf := range files {
		if xf.encrypted {
			return fmt.Errorf("xp3: entry %q is encrypted/protected (not supported)", xf.name)
		}
		out, err := archiveutil.AllocOutput(xf.origSize)
		if err != nil {
			return fmt.Errorf("xp3: %w", err)
		}
		out = out[:0]

		method := "Store"
		for _, seg := range xf.segments {
			if _, err := archiveutil.CheckOutputSize(int64(len(out))+seg.origSize, 0); err != nil {
				return fmt.Errorf("xp3: %w", err)
			}
			raw, err := archiveutil.ReadSlice(r, size, seg.offset, seg.packSize)
			if err != nil {
				return fmt.Errorf("xp3: read segment for %q: %w", xf.name, err)
			}
			if !seg.compressed {
				if int64(len(raw)) < seg.origSize {
					return fmt.Errorf("xp3: truncated stored segment for %q", xf.name)
				}
				out = append(out, raw[:seg.origSize]...)
				continue
			}
			method = "Zlib"
			zr, err := zlib.NewReader(bytes.NewReader(raw))
			if err != nil {
				return fmt.Errorf("xp3: zlib open for %q: %w", xf.name, err)
			}
			segBuf, err := archiveutil.AllocOutput(seg.origSize)
			if err != nil {
				_ = zr.Close()
				return err
			}
			if _, err := io.ReadFull(zr, segBuf); err != nil {
				_ = zr.Close()
				return fmt.Errorf("xp3: zlib read for %q: %w", xf.name, err)
			}
			_ = zr.Close()
			out = append(out, segBuf...)
		}

		if int64(len(out)) != xf.origSize {
			return fmt.Errorf("xp3: %q size mismatch (expected %d, got %d)", xf.name, xf.origSize, len(out))
		}
		if xf.hasAdler {
			if got := adler32.Checksum(out); got != xf.adler32 {
				return fmt.Errorf("xp3: %q Adler-32 mismatch (expected %08X, got %08X)", xf.name, xf.adler32, got)
			}
		}

		entry := format.Entry{
			Name:           xf.name,
			Size:           xf.origSize,
			CompressedSize: xf.packSize,
			ModTime:        xf.modTime,
			Method:         method,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}
