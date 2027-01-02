package zpk

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	zpkArchiveHeaderSize = 12
	zpkMemberHeaderSize  = 39
	zpkTrailerSize       = 2
)

var zpkMagic = [4]byte{0x01, 'Z', 'P', 'K'}

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for SpeedSOFT Z/Install Lite / ZPack Lite
// v1.0 (.zpk) archives, which store members compressed with Haruhiko Okumura's
// AR002 static-Huffman LZSS (-lh5-, 8 KiB window) and verified with CRC-16/ARC.
type Format struct{}

func (f *Format) ID() string           { return "zpk" }
func (f *Format) Name() string         { return "SpeedSOFT ZPack Lite Archive (ZPK)" }
func (f *Format) Extensions() []string { return []string{"zpk"} }
func (f *Format) Headerless() bool     { return false }

type zpkMember struct {
	name     string
	modTime  time.Time
	origSize uint32
	compSize uint32
	crc16    uint16
	dataOff  int64
}

func parseZPK(r io.ReaderAt, size int64) ([]zpkMember, error) {
	if size < zpkArchiveHeaderSize+zpkTrailerSize {
		return nil, fmt.Errorf("zpk: archive too small (%d bytes)", size)
	}
	var hdr [zpkArchiveHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[:4], zpkMagic[:]) {
		return nil, fmt.Errorf("zpk: invalid magic")
	}

	var trl [zpkTrailerSize]byte
	if _, err := r.ReadAt(trl[:], size-zpkTrailerSize); err != nil {
		return nil, err
	}
	numFiles := int(binary.LittleEndian.Uint16(trl[:]))
	dataEnd := size - zpkTrailerSize

	members := make([]zpkMember, 0, numFiles)
	off := int64(zpkArchiveHeaderSize)
	for i := 0; i < numFiles; i++ {
		if off+zpkMemberHeaderSize > dataEnd {
			return nil, fmt.Errorf("zpk: truncated member %d header at offset %d", i, off)
		}
		var mh [zpkMemberHeaderSize]byte
		if _, err := r.ReadAt(mh[:], off); err != nil {
			return nil, err
		}

		nameEnd := bytes.IndexByte(mh[:13], 0)
		if nameEnd < 0 {
			nameEnd = 13
		}
		name := strings.TrimSpace(string(mh[:nameEnd]))
		if name == "" {
			return nil, fmt.Errorf("zpk: member %d has empty filename", i)
		}

		dosTime := binary.LittleEndian.Uint16(mh[13:15])
		dosDate := binary.LittleEndian.Uint16(mh[15:17])
		origSize := binary.LittleEndian.Uint32(mh[17:21])
		compSize := binary.LittleEndian.Uint32(mh[21:25])
		wantCRC := binary.LittleEndian.Uint16(mh[25:27])

		dataOff := off + zpkMemberHeaderSize
		nextOff := dataOff + int64(compSize)
		if nextOff > dataEnd {
			return nil, fmt.Errorf("zpk: member %q data exceeds archive bounds (%d > %d)", name, nextOff, dataEnd)
		}

		members = append(members, zpkMember{
			name:     name,
			modTime:  archtime.FromDOSParts(dosDate, dosTime),
			origSize: origSize,
			compSize: compSize,
			crc16:    wantCRC,
			dataOff:  dataOff,
		})
		off = nextOff
	}
	if off != dataEnd {
		return nil, fmt.Errorf("zpk: trailing garbage between end of members (%d) and trailer (%d)", off, dataEnd)
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < zpkArchiveHeaderSize+zpkTrailerSize {
		return format.ProbeResult{}
	}
	var hdr [4]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(hdr[:], zpkMagic[:]) {
		return format.ProbeResult{}
	}
	if _, err := parseZPK(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "ZPK v1",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseZPK(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(members))
	for _, m := range members {
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			ModTime:        m.modTime,
			Method:         "LH5",
			CRC:            uint32(m.crc16),
			HasCRC:         true,
		})
	}
	return out, nil
}

func decodeMember(r io.ReaderAt, m zpkMember) ([]byte, error) {
	if m.compSize < 4 {
		if m.origSize == 0 && m.compSize == 0 {
			if m.crc16 != 0 {
				return nil, fmt.Errorf("zpk: %s CRC-16 mismatch: got 0x0000, want 0x%04X", m.name, m.crc16)
			}
			return nil, nil
		}
		return nil, fmt.Errorf("zpk: %s compressed stream too short (%d bytes)", m.name, m.compSize)
	}

	var lenBuf [4]byte
	if _, err := r.ReadAt(lenBuf[:], m.dataOff); err != nil {
		return nil, err
	}
	innerOrig := binary.LittleEndian.Uint32(lenBuf[:])
	if innerOrig != m.origSize {
		return nil, fmt.Errorf("zpk: %s inner size mismatch (%d != %d)", m.name, innerOrig, m.origSize)
	}

	var out bytes.Buffer
	if m.origSize > 0 {
		capHint, err := archiveutil.CheckOutputSize(int64(m.origSize), 0)
		if err != nil {
			return nil, fmt.Errorf("zpk: %s: %w", m.name, err)
		}
		out.Grow(capHint)
		sr := io.NewSectionReader(r, m.dataOff+4, int64(m.compSize-4))
		if err := lzhuf.DecodeLH5x(sr, &out, int64(m.origSize), lzhuf.VariantLH5, 0x00, false); err != nil {
			return nil, fmt.Errorf("zpk: decode %s: %w", m.name, err)
		}
		if uint32(out.Len()) != m.origSize {
			return nil, fmt.Errorf("zpk: %s decoded length %d != expected %d", m.name, out.Len(), m.origSize)
		}
	}

	gotCRC := crc16.ChecksumARC(out.Bytes())
	if gotCRC != m.crc16 {
		return nil, fmt.Errorf("zpk: %s CRC-16 mismatch: got 0x%04X, want 0x%04X", m.name, gotCRC, m.crc16)
	}
	return out.Bytes(), nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, err := parseZPK(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		data, err := decodeMember(r, m)
		if err != nil {
			return err
		}
		entry := format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			ModTime:        m.modTime,
			Method:         "LH5",
			CRC:            uint32(m.crc16),
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
