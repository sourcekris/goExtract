package ha

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/ha"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	methodCPY     byte = 0
	methodASC     byte = 1
	methodHSC     byte = 2
	methodDIR     byte = 14
	methodSpecial byte = 15
)

func init() {
	format.Register(&Format{})
}

// Format implements Harri Hirvola's HA (.ha) archive extraction (CPY, ASC, HSC).
type Format struct{}

func (f *Format) ID() string           { return "ha" }
func (f *Format) Name() string         { return "HA Archive (CPY/ASC/HSC)" }
func (f *Format) Extensions() []string { return []string{"ha"} }
func (f *Format) Headerless() bool     { return false }

type haEntry struct {
	name       string
	method     byte
	clen       int64
	olen       int64
	crc32      uint32
	modTime    time.Time
	dataOffset int64
	isDir      bool
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 4 {
		return format.ProbeResult{}
	}
	var hdr [4]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if hdr[0] != 'H' || hdr[1] != 'A' {
		return format.ProbeResult{}
	}
	entries, err := parseArchive(r, size)
	if err != nil || len(entries) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func readNulStr(r io.ReaderAt, size, off int64) (string, int64, error) {
	maxScan := int64(512)
	if size-off < maxScan {
		maxScan = size - off
	}
	if maxScan <= 0 {
		return "", 0, fmt.Errorf("ha: truncated string at offset %d", off)
	}
	buf := make([]byte, maxScan)
	if _, err := r.ReadAt(buf, off); err != nil {
		return "", 0, err
	}
	idx := bytes.IndexByte(buf, 0)
	if idx < 0 {
		return "", 0, fmt.Errorf("ha: unterminated string at offset %d", off)
	}
	return string(buf[:idx]), int64(idx + 1), nil
}

func parseArchive(r io.ReaderAt, size int64) ([]haEntry, error) {
	if size < 4 {
		return nil, fmt.Errorf("ha: archive too small (%d bytes)", size)
	}
	var hdr [4]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if hdr[0] != 'H' || hdr[1] != 'A' {
		return nil, fmt.Errorf("ha: invalid signature %q", hdr[0:2])
	}
	count := int(binary.LittleEndian.Uint16(hdr[2:4]))

	var entries []haEntry
	pos := int64(4)
	active := 0

	for active < count && pos < size {
		if pos+17 > size {
			return nil, fmt.Errorf("ha: truncated member header at offset %d", pos)
		}
		var mhdr [17]byte
		if _, err := r.ReadAt(mhdr[:], pos); err != nil {
			return nil, err
		}
		verType := mhdr[0]
		deleted := verType == 0xff
		ver := verType >> 4
		method := verType & 0x0f
		if !deleted {
			if ver != 2 {
				return nil, fmt.Errorf("ha: unsupported member version %d at offset %d", ver, pos)
			}
			if method != methodCPY && method != methodASC && method != methodHSC && method != methodDIR && method != methodSpecial {
				return nil, fmt.Errorf("ha: unsupported method %d at offset %d", method, pos)
			}
		}

		clen := int64(binary.LittleEndian.Uint32(mhdr[1:5]))
		olen := int64(binary.LittleEndian.Uint32(mhdr[5:9]))
		crcVal := binary.LittleEndian.Uint32(mhdr[9:13])
		unixTime := int64(binary.LittleEndian.Uint32(mhdr[13:17]))
		pos += 17

		pathRaw, n1, err := readNulStr(r, size, pos)
		if err != nil {
			return nil, err
		}
		pos += n1
		nameRaw, n2, err := readNulStr(r, size, pos)
		if err != nil {
			return nil, err
		}
		pos += n2

		if pos >= size {
			return nil, fmt.Errorf("ha: truncated machine info length at offset %d", pos)
		}
		var mdiLenBuf [1]byte
		if _, err := r.ReadAt(mdiLenBuf[:], pos); err != nil {
			return nil, err
		}
		mdiLen := int64(mdiLenBuf[0])
		pos += 1 + mdiLen
		if pos+clen > size {
			return nil, fmt.Errorf("ha: member %q data exceeds archive bounds", nameRaw)
		}

		if !deleted {
			active++
			pathClean := strings.ReplaceAll(pathRaw, "\xff", "/")
			pathClean = strings.ReplaceAll(pathClean, "\\", "/")
			pathClean = strings.Trim(pathClean, "/")
			fullName := nameRaw
			if pathClean != "" {
				if fullName != "" {
					fullName = pathClean + "/" + fullName
				} else {
					fullName = pathClean
				}
			}

			var modTime time.Time
			if unixTime > 0 {
				modTime = time.Unix(unixTime, 0).UTC()
			}

			if method != methodSpecial {
				entries = append(entries, haEntry{
					name:       fullName,
					method:     method,
					clen:       clen,
					olen:       olen,
					crc32:      crcVal,
					modTime:    modTime,
					dataOffset: pos,
					isDir:      method == methodDIR,
				})
			}
		}

		pos += clen
	}

	if active != count {
		return nil, fmt.Errorf("ha: expected %d members, found %d", count, active)
	}
	return entries, nil
}

func methodName(m byte) string {
	switch m {
	case methodCPY:
		return "CPY (Store)"
	case methodASC:
		return "ASC"
	case methodHSC:
		return "HSC"
	case methodDIR:
		return "Dir"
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
			Size:           it.olen,
			CompressedSize: it.clen,
			ModTime:        it.modTime,
			IsDir:          it.isDir,
			Method:         methodName(it.method),
			CRC:            it.crc32,
			HasCRC:         !it.isDir,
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

		cdata := make([]byte, it.clen)
		if it.clen > 0 {
			if _, err := r.ReadAt(cdata, it.dataOffset); err != nil {
				return fmt.Errorf("ha: read %q: %w", it.name, err)
			}
		}

		var raw []byte
		switch it.method {
		case methodCPY:
			raw = cdata
		case methodASC:
			raw, err = ha.DecodeASC(cdata, it.olen, ha.DefaultASCPosCodes)
			if err != nil {
				return fmt.Errorf("ha: asc decode %q: %w", it.name, err)
			}
		case methodHSC:
			raw, err = ha.DecodeHSC(cdata, it.olen, ha.DefaultHSCMaxOrder, ha.DefaultHSCNumCon)
			if err != nil {
				return fmt.Errorf("ha: hsc decode %q: %w", it.name, err)
			}
		default:
			return fmt.Errorf("ha: unsupported method %d for %q", it.method, it.name)
		}

		if got := crc32.ChecksumIEEE(raw); got != it.crc32 {
			return fmt.Errorf("ha: CRC-32 mismatch for %q (expected %08X, got %08X)", it.name, it.crc32, got)
		}

		entry := format.Entry{
			Name:           it.name,
			Size:           int64(len(raw)),
			CompressedSize: it.clen,
			ModTime:        it.modTime,
			Method:         methodName(it.method),
			CRC:            it.crc32,
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
