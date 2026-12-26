package arhangel

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	hacodec "github.com/sourcekris/goExtract/pkg/codec/ha"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	methodCPY byte = 0
	methodASC byte = 1
	methodHSC byte = 2
	methodBMC byte = 3
	methodIMC byte = 4
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for George Lyapko's ARHANGEL (.lg)
// archives (based on HA's CPY, ASC, and HSC finite-context PPM codecs).
type Format struct{}

func (f *Format) ID() string           { return "arhangel" }
func (f *Format) Name() string         { return "ARHANGEL Archive" }
func (f *Format) Extensions() []string { return []string{"lg"} }
func (f *Format) Headerless() bool     { return false }

type lgEntry struct {
	name        string
	method      byte
	predictor   byte
	rleParam    byte
	rleMode     byte
	textMode    byte
	hscOrder    int
	hscContexts int
	compSize    int64
	origSize    int64
	crc32       uint32
	modTime     time.Time
	attr        byte
	dataOffset  int64
	isDir       bool
}

func readNulStr(r io.ReaderAt, size, off int64, maxLen int) (string, int64, error) {
	scan := int64(maxLen + 1)
	if size-off < scan {
		scan = size - off
	}
	if scan <= 0 {
		return "", 0, fmt.Errorf("arhangel: truncated string at offset %d", off)
	}
	buf := make([]byte, scan)
	if _, err := r.ReadAt(buf, off); err != nil {
		return "", 0, err
	}
	idx := bytes.IndexByte(buf, 0)
	if idx < 0 {
		return "", 0, fmt.Errorf("arhangel: unterminated string at offset %d", off)
	}
	return string(buf[:idx]), int64(idx + 1), nil
}

func parseArchive(r io.ReaderAt, size int64) ([]lgEntry, error) {
	if size < 4 {
		return nil, fmt.Errorf("arhangel: archive too small (%d bytes)", size)
	}
	var hdr [4]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if hdr[0] != 'L' || hdr[1] != 'G' {
		return nil, fmt.Errorf("arhangel: invalid signature %q", hdr[0:2])
	}
	count := int(binary.LittleEndian.Uint16(hdr[2:4]))
	if count == 0 {
		return nil, fmt.Errorf("arhangel: zero member count")
	}

	entries := make([]lgEntry, 0, count)
	pos := int64(4)
	for i := 0; i < count; i++ {
		if pos+17 > size {
			return nil, fmt.Errorf("arhangel: truncated member header at offset %d", pos)
		}
		var mhdr [17]byte
		if _, err := r.ReadAt(mhdr[:], pos); err != nil {
			return nil, err
		}
		pred := mhdr[0] >> 4
		method := mhdr[0] & 0x0F
		compSize := int64(binary.LittleEndian.Uint32(mhdr[1:5]))
		origSize := int64(binary.LittleEndian.Uint32(mhdr[5:9]))
		crcVal := binary.LittleEndian.Uint32(mhdr[9:13])
		dosTime := binary.LittleEndian.Uint16(mhdr[13:15])
		dosDate := binary.LittleEndian.Uint16(mhdr[15:17])
		if compSize > origSize {
			return nil, fmt.Errorf("arhangel: compressed size %d > original size %d", compSize, origSize)
		}
		pos += 17

		pathRaw, n1, err := readNulStr(r, size, pos, 68)
		if err != nil {
			return nil, err
		}
		pos += n1
		nameRaw, n2, err := readNulStr(r, size, pos, 256)
		if err != nil {
			return nil, err
		}
		pos += n2

		if pos+2 > size {
			return nil, fmt.Errorf("arhangel: truncated attribute/extra length at offset %d", pos)
		}
		var tail [2]byte
		if _, err := r.ReadAt(tail[:], pos); err != nil {
			return nil, err
		}
		attr := tail[0]
		extraLen := int(tail[1])
		pos += 2
		if pos+int64(extraLen) > size {
			return nil, fmt.Errorf("arhangel: extra header exceeds archive bounds")
		}
		var extra []byte
		if extraLen > 0 {
			extra = make([]byte, extraLen)
			if _, err := r.ReadAt(extra, pos); err != nil {
				return nil, err
			}
		}
		pos += int64(extraLen)

		// Decode extra header per ARHANGEL.EXE 0000:3711..379E.
		hscOrder := hacodec.DefaultHSCMaxOrder
		hscContexts := hacodec.DefaultHSCNumCon
		epos := 0
		if extraLen > 2 {
			hscOrder = int(extra[0])
			hscContexts = int(binary.LittleEndian.Uint16(extra[1:3]))
			epos = 3
		}
		var rleParam, rleMode, textMode byte
		switch {
		case method == 5 || method == 6:
			method -= 4
			if epos < len(extra) {
				rleParam = extra[epos]
				epos++
			}
			rleMode = 1
			if (extraLen == 2 || extraLen == 5) && epos < len(extra) {
				rleMode = extra[epos]
				epos++
			}
		case method >= 7 && method <= 12:
			method -= 4
			for method > 2 {
				method -= 2
				textMode++
			}
		}

		if method > methodIMC {
			return nil, fmt.Errorf("arhangel: unknown compression method %d at offset %d", method, pos)
		}
		if pos+compSize > size {
			return nil, fmt.Errorf("arhangel: member %q payload exceeds archive bounds", nameRaw)
		}

		pathClean := strings.ReplaceAll(pathRaw, "\\", "/")
		pathClean = strings.Trim(pathClean, "/")
		fullName := nameRaw
		if pathClean != "" {
			if fullName != "" {
				fullName = pathClean + "/" + fullName
			} else {
				fullName = pathClean
			}
		}

		entries = append(entries, lgEntry{
			name:        fullName,
			method:      method,
			predictor:   pred,
			rleParam:    rleParam,
			rleMode:     rleMode,
			textMode:    textMode,
			hscOrder:    hscOrder,
			hscContexts: hscContexts,
			compSize:    compSize,
			origSize:    origSize,
			crc32:       crcVal,
			modTime:     archtime.FromDOSParts(dosDate, dosTime),
			attr:        attr,
			dataOffset:  pos,
			isDir:       (attr&0x10) != 0 && origSize == 0,
		})
		pos += compSize
	}

	if pos != size {
		return nil, fmt.Errorf("arhangel: trailing data (%d of %d bytes parsed)", pos, size)
	}
	return entries, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	entries, err := parseArchive(r, size)
	if err != nil || len(entries) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "ARHANGEL"}
}

func methodName(e lgEntry) string {
	if e.isDir {
		return "Dir"
	}
	switch e.method {
	case methodCPY:
		return "CPY"
	case methodASC:
		return "ASC"
	case methodHSC:
		return "HSC"
	case methodBMC:
		return "BMC"
	case methodIMC:
		return "IMC"
	default:
		return fmt.Sprintf("Method %d", e.method)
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
			Size:           it.origSize,
			CompressedSize: it.compSize,
			ModTime:        it.modTime,
			IsDir:          it.isDir,
			Method:         methodName(it),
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
		fe := format.Entry{
			Name:           it.name,
			Size:           it.origSize,
			CompressedSize: it.compSize,
			ModTime:        it.modTime,
			IsDir:          it.isDir,
			Method:         methodName(it),
			CRC:            it.crc32,
			HasCRC:         !it.isDir,
		}
		if it.isDir {
			if err := sink.WriteEntry(fe, nil); err != nil {
				return err
			}
			continue
		}
		if it.rleMode != 0 {
			return fmt.Errorf("arhangel: RLE-predictor mode %d for %q is not yet supported", it.rleMode, it.name)
		}
		if it.textMode != 0 {
			return fmt.Errorf("arhangel: English text predictor mode %d for %q is not yet supported", it.textMode, it.name)
		}
		if it.predictor > 4 {
			return fmt.Errorf("arhangel: specialized predictor %d for %q is not yet supported", it.predictor, it.name)
		}

		if _, err := archiveutil.CheckOutputSize(it.origSize, 0); err != nil {
			return fmt.Errorf("arhangel: %q: %w", it.name, err)
		}
		cdata, err := archiveutil.ReadSlice(r, size, it.dataOffset, it.compSize)
		if err != nil {
			return fmt.Errorf("arhangel: read %q: %w", it.name, err)
		}

		var raw []byte
		switch {
		case it.origSize == 0:
			raw = nil
		case it.method == methodCPY:
			if int64(len(cdata)) != it.origSize {
				return fmt.Errorf("arhangel: store size mismatch for %q", it.name)
			}
			raw = cdata
		case it.method == methodASC:
			raw, err = hacodec.DecodeASC(cdata, it.origSize, hacodec.ArhangelASCPosCodes)
			if err != nil {
				return fmt.Errorf("arhangel: asc decode %q: %w", it.name, err)
			}
		case it.method == methodHSC:
			raw, err = hacodec.DecodeHSC(cdata, it.origSize, it.hscOrder, it.hscContexts)
			if err != nil {
				return fmt.Errorf("arhangel: hsc decode %q: %w", it.name, err)
			}
		default:
			return fmt.Errorf("arhangel: unsupported method %s for %q", methodName(it), it.name)
		}

		// Simple delta-N predictor restoration (1..4).
		if it.predictor >= 1 && it.predictor <= 4 {
			archiveutil.UndoDelta(raw, int(it.predictor))
		}

		if got := crc32.ChecksumIEEE(raw); got != it.crc32 {
			return fmt.Errorf("arhangel: CRC-32 mismatch for %q (expected %08X, got %08X)", it.name, it.crc32, got)
		}

		if err := sink.WriteEntry(fe, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
