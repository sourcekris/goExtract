package alz

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/binread"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magicALZ     uint32 = 0x015A4C41 // "ALZ\x01"
	magicFile    uint32 = 0x015A4C42 // "BLZ\x01"
	magicEnd     uint32 = 0x015A4C43 // "CLZ\x01"
	magicFileEnd uint32 = 0x025A4C43 // "CLZ\x02"
	magicSplit   uint32 = 0x035A4C43 // "CLZ\x03"
	magicComment uint32 = 0x015A4C45 // "ELZ\x01"

	methodStore   uint16 = 0
	methodDeflate uint16 = 2
)

func init() {
	format.Register(&Format{})
}

// Format implements ESTsoft ALZip (.alz) archive extraction.
type Format struct{}

func (f *Format) ID() string           { return "alz" }
func (f *Format) Name() string         { return "ESTsoft ALZip (ALZ)" }
func (f *Format) Extensions() []string { return []string{"alz"} }
func (f *Format) Headerless() bool     { return false }

type alzEntry struct {
	name        string
	attr        byte
	modTime     time.Time
	bitFlags    uint16
	method      uint16
	crc         uint32
	hasCRC      bool
	packed      int64
	unpacked    int64
	dataOffset  int64
	isDir       bool
	isEncrypted bool
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 8 {
		return format.ProbeResult{}
	}
	var hdr [8]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if binary.LittleEndian.Uint32(hdr[0:4]) != magicALZ {
		return format.ProbeResult{}
	}
	if binary.LittleEndian.Uint16(hdr[4:6]) != 10 {
		return format.ProbeResult{}
	}
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func readVarSize(c *binread.Cursor, byteCount int) (int64, error) {
	switch byteCount {
	case 0:
		return 0, nil
	case 1:
		v, err := c.ReadU8()
		return int64(v), err
	case 2:
		v, err := c.ReadU16LE()
		return int64(v), err
	case 4:
		v, err := c.ReadU32LE()
		return int64(v), err
	case 8:
		v, err := c.ReadU64LE()
		if err != nil {
			return 0, err
		}
		if v > (1<<62) {
			return 0, fmt.Errorf("alz: size %d out of range", v)
		}
		return int64(v), nil
	default:
		return 0, fmt.Errorf("alz: unsupported size field width %d", byteCount)
	}
}

func parseArchive(r io.ReaderAt, size int64) ([]alzEntry, error) {
	if size < 8 {
		return nil, fmt.Errorf("alz: archive too small (%d bytes)", size)
	}
	c := binread.New(r, size)
	sig, err := c.ReadU32LE()
	if err != nil {
		return nil, fmt.Errorf("alz: read magic: %w", err)
	}
	if sig != magicALZ {
		return nil, fmt.Errorf("alz: invalid magic 0x%08x", sig)
	}
	ver, err := c.ReadU16LE()
	if err != nil {
		return nil, fmt.Errorf("alz: read version: %w", err)
	}
	if ver != 10 {
		return nil, fmt.Errorf("alz: unsupported version %d", ver)
	}
	// Disk ID (2 bytes)
	if err := c.Skip(2); err != nil {
		return nil, fmt.Errorf("alz: read disk id: %w", err)
	}

	var entries []alzEntry
	for c.Remaining() >= 4 {
		blkSig, err := c.ReadU32LE()
		if err != nil {
			return nil, fmt.Errorf("alz: read block signature: %w", err)
		}
		switch blkSig {
		case magicEnd, magicFileEnd, magicSplit, magicComment:
			return entries, nil
		case magicFile:
			fnLen, err := c.ReadU16LE()
			if err != nil {
				return nil, fmt.Errorf("alz: read filename length: %w", err)
			}
			attr, err := c.ReadU8()
			if err != nil {
				return nil, fmt.Errorf("alz: read attributes: %w", err)
			}
			dosDT, err := c.ReadU32LE()
			if err != nil {
				return nil, fmt.Errorf("alz: read timestamp: %w", err)
			}
			bitFlags, err := c.ReadU16LE()
			if err != nil {
				return nil, fmt.Errorf("alz: read bit flags: %w", err)
			}

			var method uint16
			var crcVal uint32
			var packed, unpacked int64
			hasCRC := false

			if bitFlags != 0 {
				method, err = c.ReadU16LE()
				if err != nil {
					return nil, fmt.Errorf("alz: read method: %w", err)
				}
				crcVal, err = c.ReadU32LE()
				if err != nil {
					return nil, fmt.Errorf("alz: read crc: %w", err)
				}
				hasCRC = true
				baseSize := int((bitFlags & 0xF0) >> 4)
				packed, err = readVarSize(c, baseSize)
				if err != nil {
					return nil, fmt.Errorf("alz: read packed size: %w", err)
				}
				unpacked, err = readVarSize(c, baseSize)
				if err != nil {
					return nil, fmt.Errorf("alz: read unpacked size: %w", err)
				}
			}

			fnBytes, err := c.ReadBytes(int(fnLen))
			if err != nil {
				return nil, fmt.Errorf("alz: read filename: %w", err)
			}
			name := strings.ReplaceAll(string(bytes.TrimRight(fnBytes, "\x00")), "\\", "/")

			isEncrypted := (bitFlags & 1) != 0
			if isEncrypted {
				if err := c.Skip(12); err != nil {
					return nil, fmt.Errorf("alz: truncated encryption header for %q", name)
				}
			}

			dataOff := c.Offset()
			if dataOff+packed > size {
				return nil, fmt.Errorf("alz: entry %q data exceeds archive bounds", name)
			}
			if err := c.Skip(packed); err != nil {
				return nil, err
			}

			isDir := (attr&0x10) != 0 || strings.HasSuffix(name, "/")
			if isDir {
				hasCRC = false
			}

			entries = append(entries, alzEntry{
				name:        name,
				attr:        attr,
				modTime:     archtime.FromDOS(dosDT),
				bitFlags:    bitFlags,
				method:      method,
				crc:         crcVal,
				hasCRC:      hasCRC,
				packed:      packed,
				unpacked:    unpacked,
				dataOffset:  dataOff,
				isDir:       isDir,
				isEncrypted: isEncrypted,
			})
		default:
			return nil, fmt.Errorf("alz: unknown block signature 0x%08x at offset %d", blkSig, c.Offset()-4)
		}
	}

	return entries, nil
}

func methodName(m uint16) string {
	switch m {
	case methodStore:
		return "Store"
	case methodDeflate:
		return "Deflate"
	default:
		return fmt.Sprintf("Method %d", m)
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	items, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(items))
	for i, it := range items {
		out[i] = format.Entry{
			Name:           it.name,
			Size:           it.unpacked,
			CompressedSize: it.packed,
			ModTime:        it.modTime,
			IsDir:          it.isDir,
			Method:         methodName(it.method),
			CRC:            it.crc,
			HasCRC:         it.hasCRC,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	items, err := parseArchive(r, size)
	if err != nil {
		return err
	}

	for _, it := range items {
		if it.isDir {
			entry := format.Entry{
				Name:    it.name,
				ModTime: it.modTime,
				IsDir:   true,
				Method:  "Dir",
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		if it.isEncrypted {
			return fmt.Errorf("alz: encrypted entry %q is not supported", it.name)
		}

		sr := io.NewSectionReader(r, it.dataOffset, it.packed)
		var out bytes.Buffer
		switch it.method {
		case methodStore:
			if _, err := io.Copy(&out, sr); err != nil {
				return fmt.Errorf("alz: copy %q: %w", it.name, err)
			}
		case methodDeflate:
			fr := flate.NewReader(sr)
			_, err := io.Copy(&out, fr)
			closeErr := fr.Close()
			if err != nil {
				return fmt.Errorf("alz: deflate %q: %w", it.name, err)
			}
			if closeErr != nil {
				return fmt.Errorf("alz: close deflate %q: %w", it.name, closeErr)
			}
		default:
			return fmt.Errorf("alz: unsupported compression method %d for %q", it.method, it.name)
		}

		raw := out.Bytes()
		if it.hasCRC {
			if got := crc32.ChecksumIEEE(raw); got != it.crc {
				return fmt.Errorf("alz: CRC-32 mismatch for %q (expected %08X, got %08X)", it.name, it.crc, got)
			}
		}

		entry := format.Entry{
			Name:           it.name,
			Size:           int64(len(raw)),
			CompressedSize: it.packed,
			ModTime:        it.modTime,
			Method:         methodName(it.method),
			CRC:            it.crc,
			HasCRC:         it.hasCRC,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}

	return nil
}
