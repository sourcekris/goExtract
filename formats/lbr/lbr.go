package lbr

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	sectorSize    = 128
	dirEntrySize  = 32
	slotsPerSec   = sectorSize / dirEntrySize // 4
	statusActive  = 0x00
	statusDeleted = 0xfe
	statusUnused  = 0xff
)

var dirSignature = []byte{0x00, ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' '}

func init() {
	format.Register(&Format{})
}

// Format implements CP/M LU Library Archive (.lbr) extraction (LUDEF5 spec).
type Format struct{}

func (f *Format) ID() string           { return "lbr" }
func (f *Format) Name() string         { return "CP/M Library Archive (LBR)" }
func (f *Format) Extensions() []string { return []string{"lbr"} }
func (f *Format) Headerless() bool     { return false }

type lbrEntry struct {
	name       string
	offsetSec  uint16
	lengthSec  uint16
	crc        uint16
	pad        uint8
	modTime    time.Time
	exactBytes int64
}

type lbrArchive struct {
	dirSectors uint16
	dirCRC     uint16
	dirCRCValid bool
	entries    []lbrEntry
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	arc, err := parseDirectory(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	if arc.dirCRC != 0 && arc.dirCRCValid {
		return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "LUDEF5"}
	}
	return format.ProbeResult{Confidence: format.ConfidenceHeuristic, Variant: "CP/M"}
}

func parseDirectory(r io.ReaderAt, size int64) (*lbrArchive, error) {
	if size < sectorSize {
		return nil, fmt.Errorf("lbr: archive too small (%d bytes)", size)
	}

	var slot0 [dirEntrySize]byte
	if _, err := r.ReadAt(slot0[:], 0); err != nil {
		return nil, fmt.Errorf("lbr: read directory header: %w", err)
	}
	if !bytes.Equal(slot0[:12], dirSignature) {
		return nil, fmt.Errorf("lbr: missing LBR directory signature")
	}

	dirOff := binary.LittleEndian.Uint16(slot0[12:14])
	dirSecs := binary.LittleEndian.Uint16(slot0[14:16])
	if dirOff != 0 || dirSecs == 0 {
		return nil, fmt.Errorf("lbr: invalid directory descriptor (offset=%d sectors=%d)", dirOff, dirSecs)
	}

	dirBytesLen := int64(dirSecs) * sectorSize
	if dirBytesLen > size {
		return nil, fmt.Errorf("lbr: directory size %d exceeds file size %d", dirBytesLen, size)
	}

	dirRaw := make([]byte, dirBytesLen)
	if _, err := r.ReadAt(dirRaw, 0); err != nil {
		return nil, fmt.Errorf("lbr: read directory: %w", err)
	}

	dirCRC := binary.LittleEndian.Uint16(dirRaw[16:18])
	crcValid := false
	if dirCRC != 0 {
		// LUDEF5 computes CRC over the entire directory with bytes 16..17 zeroed.
		checkBuf := make([]byte, len(dirRaw))
		copy(checkBuf, dirRaw)
		checkBuf[16] = 0
		checkBuf[17] = 0
		crcValid = crc16.ChecksumXMODEM(checkBuf) == dirCRC
	}

	nslots := int(dirSecs) * slotsPerSec
	var entries []lbrEntry
	for i := 1; i < nslots; i++ {
		slot := dirRaw[i*dirEntrySize : (i+1)*dirEntrySize]
		stat := slot[0]
		switch stat {
		case statusUnused, statusDeleted:
			continue
		case statusActive:
			// active entry
		default:
			return nil, fmt.Errorf("lbr: invalid directory slot %d status 0x%02x", i, stat)
		}

		name := formatCPMName(slot[1:9], slot[9:12])
		if name == "" {
			return nil, fmt.Errorf("lbr: empty filename in slot %d", i)
		}

		offSec := binary.LittleEndian.Uint16(slot[12:14])
		lenSec := binary.LittleEndian.Uint16(slot[14:16])
		entryCRC := binary.LittleEndian.Uint16(slot[16:18])
		dateC := binary.LittleEndian.Uint16(slot[18:20])
		dateU := binary.LittleEndian.Uint16(slot[20:22])
		timeC := binary.LittleEndian.Uint16(slot[22:24])
		timeU := binary.LittleEndian.Uint16(slot[24:26])
		pad := slot[26]

		byteOff := int64(offSec) * sectorSize
		rawLen := int64(lenSec) * sectorSize
		if int64(offSec) < int64(dirSecs) && lenSec > 0 {
			return nil, fmt.Errorf("lbr: entry %q overlaps directory", name)
		}
		if byteOff+rawLen > size {
			return nil, fmt.Errorf("lbr: entry %q data [%d..%d] exceeds archive size %d", name, byteOff, byteOff+rawLen, size)
		}
		if pad >= sectorSize {
			return nil, fmt.Errorf("lbr: entry %q has invalid pad count %d", name, pad)
		}

		exact := rawLen
		if lenSec > 0 && pad > 0 {
			exact -= int64(pad)
		}

		modTime := archtime.FromCPM(dateU, timeU)
		if modTime.IsZero() {
			modTime = archtime.FromCPM(dateC, timeC)
		}

		entries = append(entries, lbrEntry{
			name:       name,
			offsetSec:  offSec,
			lengthSec:  lenSec,
			crc:        entryCRC,
			pad:        pad,
			modTime:    modTime,
			exactBytes: exact,
		})
	}

	return &lbrArchive{
		dirSectors:  dirSecs,
		dirCRC:      dirCRC,
		dirCRCValid: crcValid,
		entries:     entries,
	}, nil
}

func formatCPMName(nameField, extField []byte) string {
	var nb strings.Builder
	for _, b := range nameField {
		b &= 0x7f // strip CP/M attribute high bit if set
		if b == ' ' || b == 0 {
			break
		}
		if b < 0x20 || b > 0x7e {
			return ""
		}
		nb.WriteByte(b)
	}
	var eb strings.Builder
	for _, b := range extField {
		b &= 0x7f
		if b == ' ' || b == 0 {
			break
		}
		if b < 0x20 || b > 0x7e {
			return ""
		}
		eb.WriteByte(b)
	}

	name := strings.ToLower(nb.String())
	ext := strings.ToLower(eb.String())
	if name == "" {
		return ""
	}
	if ext != "" {
		return name + "." + ext
	}
	return name
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseDirectory(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(arc.entries))
	for i, it := range arc.entries {
		out[i] = format.Entry{
			Name:           it.name,
			Size:           it.exactBytes,
			CompressedSize: int64(it.lengthSec) * sectorSize,
			ModTime:        it.modTime,
			Method:         "Store",
			CRC:            uint32(it.crc),
			HasCRC:         it.crc != 0,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arc, err := parseDirectory(r, size)
	if err != nil {
		return err
	}

	for _, it := range arc.entries {
		rawLen := int64(it.lengthSec) * sectorSize
		raw := make([]byte, rawLen)
		if rawLen > 0 {
			if _, err := r.ReadAt(raw, int64(it.offsetSec)*sectorSize); err != nil {
				return fmt.Errorf("lbr: read %q: %w", it.name, err)
			}
			if it.crc != 0 {
				if got := crc16.ChecksumXMODEM(raw); got != it.crc {
					return fmt.Errorf("lbr: CRC mismatch for %q (expected %04X, got %04X)", it.name, it.crc, got)
				}
			}
		}

		payload := raw[:it.exactBytes]
		entry := format.Entry{
			Name:           it.name,
			Size:           int64(len(payload)),
			CompressedSize: rawLen,
			ModTime:        it.modTime,
			Method:         "Store",
			CRC:            uint32(it.crc),
			HasCRC:         it.crc != 0,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(payload)); err != nil {
			return err
		}
	}
	return nil
}
