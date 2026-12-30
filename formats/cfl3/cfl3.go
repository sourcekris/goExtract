// Package cfl3 implements extraction for Fathammer Compressed File Library 3
// ("CFL3" ... "3CFL") archives using Store and standard Zlib compression.
package cfl3

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	headMagic  = "CFL3"
	tailMagic  = "3CFL"
	maxMembers = 100000
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for CFL3 archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "cfl3" }
func (f *Format) Name() string         { return "Compressed File Library 3 (CFL3)" }
func (f *Format) Extensions() []string { return []string{"cfl", "cfz"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name     string
	origSize int64
	offset   int64
	flags    uint32 // 0 = Store, 1 = Zlib
}

// decompressZlibChunk decodes a CFL3 zlib chunk. Fathammer's CFL3 writer
// often omits the trailing 4-byte Adler-32 checksum (setting chunkLen = 4 +
// len(zlibHeader + deflateData)), so we validate the 2-byte RFC 1950 header,
// prefer full zlib verification when Adler-32 is present, and fall back to
// strict raw DEFLATE EOF + exact length verification when Adler-32 is absent.
func decompressZlibChunk(data []byte, origLen int64) ([]byte, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("truncated zlib header")
	}
	cmf, flg := data[0], data[1]
	if (cmf&0x0f) != 8 || (cmf>>4) > 7 || (uint16(cmf)*256+uint16(flg))%31 != 0 || (flg&0x20) != 0 {
		return nil, fmt.Errorf("invalid zlib header 0x%02x 0x%02x", cmf, flg)
	}
	if zr, err := zlib.NewReader(bytes.NewReader(data)); err == nil {
		raw, rerr := io.ReadAll(io.LimitReader(zr, origLen+1))
		_ = zr.Close()
		if rerr == nil && int64(len(raw)) == origLen {
			return raw, nil
		}
	}
	fr := flate.NewReader(bytes.NewReader(data[2:]))
	raw, err := io.ReadAll(io.LimitReader(fr, origLen+1))
	_ = fr.Close()
	if err != nil {
		return nil, fmt.Errorf("deflate decode: %w", err)
	}
	if int64(len(raw)) != origLen {
		return nil, fmt.Errorf("length mismatch (got %d, want %d)", len(raw), origLen)
	}
	return raw, nil
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < 24 {
		return nil, fmt.Errorf("cfl3: archive too short")
	}
	var head [12]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[0:4]) != headMagic {
		return nil, fmt.Errorf("cfl3: invalid header magic")
	}
	var tail [8]byte
	if _, err := r.ReadAt(tail[:], size-8); err != nil {
		return nil, err
	}
	if string(tail[4:8]) != tailMagic {
		return nil, fmt.Errorf("cfl3: invalid footer magic")
	}

	dirOff := int64(binary.LittleEndian.Uint32(head[4:8]))
	if dirOff < 12 || dirOff+12 > size-8 {
		return nil, fmt.Errorf("cfl3: directory offset %d out of bounds", dirOff)
	}

	var dirHdr [12]byte
	if _, err := r.ReadAt(dirHdr[:], dirOff); err != nil {
		return nil, err
	}
	dirFlags := binary.LittleEndian.Uint32(dirHdr[0:4])
	var dirRaw []byte
	switch dirFlags {
	case 0:
		dirLen := int64(binary.LittleEndian.Uint32(dirHdr[4:8]))
		if dirOff+8+dirLen > size-8 || dirLen > 64<<20 {
			return nil, fmt.Errorf("cfl3: invalid uncompressed directory size %d", dirLen)
		}
		var err error
		dirRaw, err = archiveutil.ReadSlice(r, size, dirOff+8, dirLen)
		if err != nil {
			return nil, err
		}
	case 1:
		chunkLen := int64(binary.LittleEndian.Uint32(dirHdr[4:8]))
		origLen := int64(binary.LittleEndian.Uint32(dirHdr[8:12]))
		if chunkLen < 6 || dirOff+8+chunkLen > size-8 || origLen <= 0 || origLen > 64<<20 {
			return nil, fmt.Errorf("cfl3: invalid compressed directory (%d -> %d)", chunkLen, origLen)
		}
		zdata, err := archiveutil.ReadSlice(r, size, dirOff+12, chunkLen-4)
		if err != nil {
			return nil, err
		}
		dirRaw, err = decompressZlibChunk(zdata, origLen)
		if err != nil {
			return nil, fmt.Errorf("cfl3: directory: %w", err)
		}
	default:
		return nil, fmt.Errorf("cfl3: unsupported directory flags 0x%x", dirFlags)
	}

	var members []member
	p := 0
	for p < len(dirRaw) {
		if p+14 > len(dirRaw) {
			return nil, fmt.Errorf("cfl3: truncated directory entry at %d", p)
		}
		origSize := int64(binary.LittleEndian.Uint32(dirRaw[p : p+4]))
		offset := int64(binary.LittleEndian.Uint32(dirRaw[p+4 : p+8]))
		flags := binary.LittleEndian.Uint32(dirRaw[p+8 : p+12])
		nameLen := int(binary.LittleEndian.Uint16(dirRaw[p+12 : p+14]))
		p += 14
		if nameLen <= 0 || p+nameLen > len(dirRaw) {
			return nil, fmt.Errorf("cfl3: invalid entry filename length %d", nameLen)
		}
		name, err := archiveutil.CleanName(dirRaw[p : p+nameLen])
		if err != nil || name == "" {
			return nil, fmt.Errorf("cfl3: invalid entry name")
		}
		p += nameLen
		if offset < 12 || offset >= dirOff {
			return nil, fmt.Errorf("cfl3: entry %q offset %d out of bounds", name, offset)
		}
		members = append(members, member{
			name:     name,
			origSize: origSize,
			offset:   offset,
			flags:    flags,
		})
		if len(members) > maxMembers {
			return nil, fmt.Errorf("cfl3: too many entries")
		}
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("cfl3: empty archive")
	}
	return members, nil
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
		meth := "Store"
		if m.flags&0x0f == 1 {
			meth = "Zlib"
		}
		out[i] = format.Entry{
			Name:   m.name,
			Size:   m.origSize,
			Method: meth,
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
		if _, err := archiveutil.CheckOutputSize(m.origSize, 0); err != nil {
			return fmt.Errorf("cfl3: %s: %w", m.name, err)
		}
		var raw []byte
		var cSize int64
		meth := "Store"
		switch m.flags & 0x0f {
		case 0:
			var hdr [4]byte
			if _, err := r.ReadAt(hdr[:], m.offset); err != nil {
				return fmt.Errorf("cfl3: %s: %w", m.name, err)
			}
			storedLen := int64(binary.LittleEndian.Uint32(hdr[:]))
			if storedLen != m.origSize {
				return fmt.Errorf("cfl3: %s: stored size mismatch (%d != %d)", m.name, storedLen, m.origSize)
			}
			raw, err = archiveutil.ReadSlice(r, size, m.offset+4, storedLen)
			if err != nil {
				return fmt.Errorf("cfl3: %s: %w", m.name, err)
			}
			cSize = storedLen
		case 1:
			meth = "Zlib"
			var hdr [8]byte
			if _, err := r.ReadAt(hdr[:], m.offset); err != nil {
				return fmt.Errorf("cfl3: %s: %w", m.name, err)
			}
			chunkLen := int64(binary.LittleEndian.Uint32(hdr[0:4]))
			origLen := int64(binary.LittleEndian.Uint32(hdr[4:8]))
			if origLen != m.origSize || chunkLen < 6 || m.offset+4+chunkLen > size-8 {
				return fmt.Errorf("cfl3: %s: invalid zlib payload bounds", m.name)
			}
			zdata, err := archiveutil.ReadSlice(r, size, m.offset+8, chunkLen-4)
			if err != nil {
				return fmt.Errorf("cfl3: %s: %w", m.name, err)
			}
			raw, err = decompressZlibChunk(zdata, origLen)
			if err != nil {
				return fmt.Errorf("cfl3: %s: %w", m.name, err)
			}
			cSize = chunkLen - 4
		default:
			return fmt.Errorf("cfl3: %s: unsupported compression flags 0x%x", m.name, m.flags)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: cSize,
			Method:         meth,
		}, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
