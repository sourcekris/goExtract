package arq

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	arqPrefixSize = 8
	arqMetaSize   = 33

	arqMethodStore   = 1
	arqMethodCrusher = 2

	arqFlagEncrypted = 0x0004
	arqFlagDeleted   = 0x0008
)

var arqMagic = [4]byte{0x67, 0x57, 0x04, 0x01}

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for DC Micro Development's ARQ Crusher!
// (.arq) archives, supporting Stored and Crusher LZHUF (-lh4-, 4 KiB window)
// entries, subdirectories, and CRC-32 verification.
type Format struct{}

func (f *Format) ID() string           { return "arq" }
func (f *Format) Name() string         { return "ARQ Crusher! Archive" }
func (f *Format) Extensions() []string { return []string{"arq"} }
func (f *Format) Headerless() bool     { return false }

type arqEntry struct {
	name       string
	verMade    byte
	verNeed    byte
	modTime    time.Time
	compSize   int64
	origSize   int64
	crc32      uint32
	method     uint16
	flags      uint16
	dataOffset int64
}

func parseArchive(r io.ReaderAt, size int64) ([]arqEntry, byte, error) {
	if size < arqPrefixSize+arqMetaSize {
		return nil, 0, fmt.Errorf("arq: archive too small (%d bytes)", size)
	}

	var entries []arqEntry
	var verMade byte
	var pos int64
	sawEOF := false

	for pos < size {
		if pos+arqPrefixSize > size {
			return nil, 0, fmt.Errorf("arq: truncated header prefix at offset %d", pos)
		}
		var pfx [arqPrefixSize]byte
		if _, err := r.ReadAt(pfx[:], pos); err != nil {
			return nil, 0, err
		}
		if pfx[0] != arqMagic[0] || pfx[1] != arqMagic[1] || pfx[2] != arqMagic[2] || pfx[3] != arqMagic[3] {
			return nil, 0, fmt.Errorf("arq: invalid header magic at offset %d", pos)
		}
		if verMade == 0 {
			verMade = pfx[4]
		}
		nameLen := int(binary.LittleEndian.Uint16(pfx[6:8]))
		if nameLen > 254 {
			return nil, 0, fmt.Errorf("arq: invalid filename length %d at offset %d", nameLen, pos)
		}
		pos += arqPrefixSize

		if pos+int64(nameLen)+arqMetaSize > size {
			return nil, 0, fmt.Errorf("arq: truncated entry metadata at offset %d", pos)
		}
		var name string
		if nameLen > 0 {
			nbuf := make([]byte, nameLen)
			if _, err := r.ReadAt(nbuf, pos); err != nil {
				return nil, 0, err
			}
			name = strings.ReplaceAll(string(nbuf), "\\", "/")
			pos += int64(nameLen)
		}

		var meta [arqMetaSize]byte
		if _, err := r.ReadAt(meta[:], pos); err != nil {
			return nil, 0, err
		}
		pos += arqMetaSize

		if nameLen == 0 {
			sawEOF = true
			break
		}

		unixTime := int64(binary.LittleEndian.Uint32(meta[0:4]))
		compSize := int64(binary.LittleEndian.Uint32(meta[10:14]))
		origSize := int64(binary.LittleEndian.Uint32(meta[14:18]))
		crcVal := binary.LittleEndian.Uint32(meta[18:22])
		// meta[22] is the 1-byte compression method (1=Store, 2=Crusher);
		// meta[23] may hold a non-zero parameter byte (e.g. 0x0A in ARQ v3.0).
		method := uint16(meta[22])
		flags := binary.LittleEndian.Uint16(meta[24:26])

		if method != arqMethodStore && method != arqMethodCrusher {
			return nil, 0, fmt.Errorf("arq: unsupported compression method %d for %q", method, name)
		}
		if pos+compSize > size {
			return nil, 0, fmt.Errorf("arq: payload for %q exceeds archive bounds", name)
		}

		if (flags & arqFlagDeleted) == 0 {
			var mt time.Time
			if unixTime > 0 {
				mt = time.Unix(unixTime, 0).UTC()
			}
			entries = append(entries, arqEntry{
				name:       name,
				verMade:    pfx[4],
				verNeed:    pfx[5],
				modTime:    mt,
				compSize:   compSize,
				origSize:   origSize,
				crc32:      crcVal,
				method:     method,
				flags:      flags,
				dataOffset: pos,
			})
		}
		pos += compSize
	}

	if !sawEOF || pos != size {
		return nil, 0, fmt.Errorf("arq: missing EOF terminator or trailing bytes (%d/%d)", pos, size)
	}
	return entries, verMade, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	entries, ver, err := parseArchive(r, size)
	if err != nil || len(entries) == 0 {
		return format.ProbeResult{}
	}
	variant := "ARQ"
	if ver != 0 {
		variant = fmt.Sprintf("ARQ %d.%d", ver>>4, ver&0x0F)
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variant}
}

func methodName(m uint16) string {
	switch m {
	case arqMethodStore:
		return "Stored"
	case arqMethodCrusher:
		return "Crusher"
	default:
		return fmt.Sprintf("Method %d", m)
	}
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
			Method:         methodName(it.method),
			CRC:            it.crc32,
			HasCRC:         true,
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
		if (it.flags & arqFlagEncrypted) != 0 {
			return fmt.Errorf("arq: encrypted entry %q is not supported", it.name)
		}
		fe := format.Entry{
			Name:           it.name,
			Size:           it.origSize,
			CompressedSize: it.compSize,
			ModTime:        it.modTime,
			Method:         methodName(it.method),
			CRC:            it.crc32,
			HasCRC:         true,
		}

		cdata := make([]byte, it.compSize)
		if it.compSize > 0 {
			if _, err := r.ReadAt(cdata, it.dataOffset); err != nil {
				return fmt.Errorf("arq: read %q: %w", it.name, err)
			}
		}

		var plain []byte
		switch {
		case it.origSize == 0:
			plain = nil
		case it.method == arqMethodStore:
			if int64(len(cdata)) != it.origSize {
				return fmt.Errorf("arq: store size mismatch for %q (%d vs %d)", it.name, len(cdata), it.origSize)
			}
			plain = cdata
		case it.method == arqMethodCrusher:
			var out bytes.Buffer
			if err := lzhuf.DecodeLH5x(bytes.NewReader(cdata), &out, it.origSize, lzhuf.VariantLH4, 0x00, false); err != nil {
				return fmt.Errorf("arq: decompress %q: %w", it.name, err)
			}
			plain = out.Bytes()
		default:
			return fmt.Errorf("arq: unsupported method %d for %q", it.method, it.name)
		}

		if got := crc32.ChecksumIEEE(cdata); got != it.crc32 {
			return fmt.Errorf("arq: CRC-32 mismatch for %q (got %08X, want %08X)", it.name, got, it.crc32)
		}
		if err := sink.WriteEntry(fe, bytes.NewReader(plain)); err != nil {
			return err
		}
	}
	return nil
}
