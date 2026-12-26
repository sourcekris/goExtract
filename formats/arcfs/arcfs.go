package arcfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/codec/rle90"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	arcfsHeaderSize = 96
	arcfsEntrySize  = 36
	arcfsMaxDepth   = 32

	arcfsEndDir     byte = 0x00
	arcfsDeleted    byte = 0x01
	arcfsStore      byte = 0x82
	arcfsPacked     byte = 0x83
	arcfsCrunched   byte = 0x88
	arcfsSquashed   byte = 0x89
	arcfsCompressed byte = 0xFF
)

var arcfsMagic = [8]byte{'A', 'r', 'c', 'h', 'i', 'v', 'e', 0x00}

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Acorn RISC OS ArcFS (.arc) archives,
// supporting Store (0x82), Packed/RLE90 (0x83), Crunched (0x88), Squashed (0x89),
// Compressed/LZW (0xFF), nested directories, RISC OS timestamps, and CRC-16/ARC.
type Format struct{}

func (f *Format) ID() string           { return "arcfs" }
func (f *Format) Name() string         { return "Acorn ArcFS Archive" }
func (f *Format) Extensions() []string { return []string{"arc"} }
func (f *Format) Headerless() bool     { return false }

type arcfsMember struct {
	name       string
	method     byte
	origSize   int64
	compSize   int64
	dataOffset int64
	modTime    time.Time
	crc16      uint16
	lzwMaxBits int
	isDir      bool
}

type parsedArcFS struct {
	verRead uint32
	members []arcfsMember
}

func methodLabel(m byte) string {
	switch m {
	case arcfsStore:
		return "Store"
	case arcfsPacked:
		return "Packed (RLE90)"
	case arcfsCrunched:
		return "Crunched (LZW+RLE90)"
	case arcfsSquashed:
		return "Squashed (LZW13)"
	case arcfsCompressed:
		return "Compressed (LZW)"
	default:
		return fmt.Sprintf("ArcFS-0x%02X", m)
	}
}

func parseArcFS(r io.ReaderAt, size int64) (*parsedArcFS, error) {
	if size < arcfsHeaderSize {
		return nil, fmt.Errorf("arcfs: archive too small (%d bytes)", size)
	}
	var hdr [arcfsHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[:8], arcfsMagic[:]) {
		return nil, errors.New("arcfs: invalid magic")
	}
	hdrLen := int64(binary.LittleEndian.Uint32(hdr[8:12]))
	dataOffBase := int64(binary.LittleEndian.Uint32(hdr[12:16]))
	verRead := binary.LittleEndian.Uint32(hdr[16:20])
	formatVer := binary.LittleEndian.Uint32(hdr[24:28])
	if formatVer != 0 {
		return nil, fmt.Errorf("arcfs: unsupported format version %d", formatVer)
	}
	if hdrLen < 0 || hdrLen%arcfsEntrySize != 0 || arcfsHeaderSize+hdrLen > size {
		return nil, fmt.Errorf("arcfs: invalid header length %d", hdrLen)
	}
	if dataOffBase < arcfsHeaderSize+hdrLen || dataOffBase > size {
		return nil, fmt.Errorf("arcfs: invalid data offset %d", dataOffBase)
	}

	numSlots := int(hdrLen / arcfsEntrySize)
	if numSlots > 100000 {
		return nil, fmt.Errorf("arcfs: implausible entry count %d", numSlots)
	}
	table := make([]byte, hdrLen)
	if hdrLen > 0 {
		if _, err := r.ReadAt(table, arcfsHeaderSize); err != nil {
			return nil, err
		}
	}

	var dirStack []string
	var members []arcfsMember

	for i := 0; i < numSlots; i++ {
		rec := table[i*arcfsEntrySize : (i+1)*arcfsEntrySize]
		infoByte := rec[0]
		if infoByte == arcfsDeleted {
			continue
		}
		if infoByte == arcfsEndDir {
			if len(dirStack) > 0 {
				dirStack = dirStack[:len(dirStack)-1]
			}
			continue
		}

		infoWord := binary.LittleEndian.Uint32(rec[32:36])
		isDir := (infoWord & 0x80000000) != 0

		rawName := rec[1:12]
		if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
			rawName = rawName[:nul]
		}
		name := strings.TrimSpace(string(rawName))
		if name == "" {
			return nil, fmt.Errorf("arcfs: empty filename in entry %d", i)
		}
		for _, c := range []byte(name) {
			if c < 0x20 || c == 0x7F {
				return nil, fmt.Errorf("arcfs: invalid filename byte 0x%02X in entry %d", c, i)
			}
		}

		origLen := int64(binary.LittleEndian.Uint32(rec[12:16]))
		loadAddr := binary.LittleEndian.Uint32(rec[16:20])
		execAddr := binary.LittleEndian.Uint32(rec[20:24])
		attribs := binary.LittleEndian.Uint32(rec[24:28])
		compLen := int64(binary.LittleEndian.Uint32(rec[28:32]))

		modTime := archtime.FromRISCOS(loadAddr, execAddr)
		crcVal := uint16(attribs >> 16)
		lzwBits := int((attribs >> 8) & 0xFF)

		if isDir {
			if len(dirStack) >= arcfsMaxDepth {
				return nil, errors.New("arcfs: directory nesting exceeds limit")
			}
			dirStack = append(dirStack, name)
			members = append(members, arcfsMember{
				name:    strings.Join(dirStack, "/"),
				method:  infoByte,
				modTime: modTime,
				isDir:   true,
			})
			continue
		}

		fullName := name
		if len(dirStack) > 0 {
			fullName = strings.Join(dirStack, "/") + "/" + name
		}
		dataOff := dataOffBase + int64(infoWord)
		if dataOff < dataOffBase || compLen < 0 || dataOff+compLen > size {
			return nil, fmt.Errorf("arcfs: member %q payload [%d..%d] out of bounds", fullName, dataOff, dataOff+compLen)
		}

		members = append(members, arcfsMember{
			name:       fullName,
			method:     infoByte,
			origSize:   origLen,
			compSize:   compLen,
			dataOffset: dataOff,
			modTime:    modTime,
			crc16:      crcVal,
			lzwMaxBits: lzwBits,
		})
	}

	return &parsedArcFS{
		verRead: verRead,
		members: members,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < arcfsHeaderSize {
		return format.ProbeResult{}
	}
	var magic [8]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(magic[:], arcfsMagic[:]) {
		return format.ProbeResult{}
	}
	arc, err := parseArcFS(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := "ArcFS"
	if arc.verRead > 0 {
		variant = fmt.Sprintf("ArcFS v%d.%02d", arc.verRead/100, arc.verRead%100)
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseArcFS(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(arc.members))
	for i, m := range arc.members {
		method := methodLabel(m.method)
		if m.isDir {
			method = "Dir"
		}
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			IsDir:          m.isDir,
			Method:         method,
			CRC:            uint32(m.crc16),
			HasCRC:         !m.isDir && m.crc16 != 0,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arc, err := parseArcFS(r, size)
	if err != nil {
		return err
	}
	for _, m := range arc.members {
		if m.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    m.name,
				ModTime: m.modTime,
				IsDir:   true,
				Method:  "Dir",
			}, nil); err != nil {
				return err
			}
			continue
		}

		initCap, err := archiveutil.CheckOutputSize(m.origSize, 0)
		if err != nil {
			return fmt.Errorf("arcfs: %q: %w", m.name, err)
		}
		sr := io.NewSectionReader(r, m.dataOffset, m.compSize)
		var raw []byte

		switch m.method {
		case arcfsStore:
			if m.compSize != m.origSize {
				return fmt.Errorf("arcfs: stored member %q size mismatch (%d != %d)", m.name, m.compSize, m.origSize)
			}
			raw, err = archiveutil.AllocOutput(m.origSize)
			if err != nil {
				return fmt.Errorf("arcfs: %q: %w", m.name, err)
			}
			if m.origSize > 0 {
				if _, err := io.ReadFull(sr, raw); err != nil {
					return fmt.Errorf("arcfs: read %q: %w", m.name, err)
				}
			}
		case arcfsPacked:
			var out bytes.Buffer
			if initCap > 0 {
				out.Grow(initCap)
			}
			if _, err := io.Copy(&out, io.LimitReader(rle90.NewReader(sr), m.origSize)); err != nil {
				return fmt.Errorf("arcfs: rle90 %q: %w", m.name, err)
			}
			raw = out.Bytes()
		case arcfsCrunched:
			maxBits := m.lzwMaxBits
			if maxBits == 0 {
				maxBits = 12
			}
			if maxBits < 9 || maxBits > 16 {
				return fmt.Errorf("arcfs: invalid LZW maxBits %d for %q", maxBits, m.name)
			}
			lzwCap := m.origSize*2 + 4096
			if lzwCap < 65536 {
				lzwCap = 65536
			}
			if lzwCap > archiveutil.DefaultMaxMemberBytes {
				lzwCap = archiveutil.DefaultMaxMemberBytes
			}
			cfg := lzwstd.UnixCompressConfig(maxBits, lzwCap)
			cfg.TolerateTrailingJunk = true
			var lzwOut bytes.Buffer
			if err := lzwstd.Decode(sr, &lzwOut, cfg); err != nil {
				return fmt.Errorf("arcfs: lzw %q: %w", m.name, err)
			}
			var out bytes.Buffer
			if initCap > 0 {
				out.Grow(initCap)
			}
			if _, err := io.Copy(&out, io.LimitReader(rle90.NewReader(bytes.NewReader(lzwOut.Bytes())), m.origSize)); err != nil {
				return fmt.Errorf("arcfs: crunch rle90 %q: %w", m.name, err)
			}
			raw = out.Bytes()
		case arcfsSquashed:
			var out bytes.Buffer
			if initCap > 0 {
				out.Grow(initCap)
			}
			cfg := lzwstd.UnixCompressConfig(13, m.origSize)
			cfg.TolerateTrailingJunk = true
			if err := lzwstd.Decode(sr, &out, cfg); err != nil {
				return fmt.Errorf("arcfs: squashed %q: %w", m.name, err)
			}
			raw = out.Bytes()
		case arcfsCompressed:
			maxBits := m.lzwMaxBits
			if maxBits == 0 {
				maxBits = 12
			}
			if maxBits < 9 || maxBits > 16 {
				return fmt.Errorf("arcfs: invalid LZW maxBits %d for %q", maxBits, m.name)
			}
			var out bytes.Buffer
			if initCap > 0 {
				out.Grow(initCap)
			}
			cfg := lzwstd.UnixCompressConfig(maxBits, m.origSize)
			cfg.TolerateTrailingJunk = true
			if err := lzwstd.Decode(sr, &out, cfg); err != nil {
				return fmt.Errorf("arcfs: compressed %q: %w", m.name, err)
			}
			raw = out.Bytes()
		default:
			return fmt.Errorf("arcfs: unsupported method 0x%02X for %q", m.method, m.name)
		}

		if int64(len(raw)) != m.origSize {
			return fmt.Errorf("arcfs: size mismatch for %q (got %d, want %d)", m.name, len(raw), m.origSize)
		}
		if m.crc16 != 0 {
			if got := crc16.ChecksumARC(raw); got != m.crc16 {
				return fmt.Errorf("arcfs: CRC-16 mismatch for %q (expected %04X, got %04X)", m.name, m.crc16, got)
			}
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(raw)),
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         methodLabel(m.method),
			CRC:            uint32(m.crc16),
			HasCRC:         m.crc16 != 0,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
