package imp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	impHeaderSize       = 0x2A
	impRecordSize       = 0x26
	impMaxMembers       = 100000
	impMaxDirPacked     = 4 * 1024 * 1024
	impMaxDirUnpacked   = 16 * 1024 * 1024
	impMaxName          = 4096
	impMaxDecoded       = 256 * 1024 * 1024
	impUnsupportedFlags = 0x0005 // 0x0001 (multi-volume) | 0x0004 (encrypted/unsupported)
)

var (
	impMagic    = [4]byte{'I', 'M', 'P', '\n'}
	impDirMagic = [6]byte{'I', 'M', 'P', 'D', 'E', 0}
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Technelysium's IMP v1.x (.imp)
// solid archives, supporting Store (method 0), IMP LZ77 + multi-table Huffman
// + delta post-filter (methods 1 & 3), IMP BWT + MTF + Huffman (method 2),
// 16/32-bit x86 branch un-filtering, compressed directory decoding, and
// header/record/member CRC verification.
type Format struct{}

func (f *Format) ID() string           { return "imp" }
func (f *Format) Name() string         { return "Technelysium IMP Archive" }
func (f *Format) Extensions() []string { return []string{"imp"} }
func (f *Format) Headerless() bool     { return false }

type impMember struct {
	name         string
	isDir        bool
	streamBase   int64
	streamOffset int64
	origSize     int64
	crc32        uint32
	attr         byte
	modTime      time.Time
	index        int
}

type parsedIMP struct {
	flags   uint16
	members []impMember
}

// impCheck16 computes the low 16 bits of IEEE CRC-32 over data with the
// 2-byte checksum slot at hole treated as zero.
func impCheck16(data []byte, hole int) uint16 {
	return archiveutil.CRC16HoleIEEE(data, hole)
}

func parseIMP(r io.ReaderAt, size int64) (*parsedIMP, error) {
	if size < impHeaderSize || size > 0x7FFFFFFF {
		return nil, errors.New("imp: invalid archive size")
	}
	var hdr [impHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[:4], impMagic[:]) {
		return nil, errors.New("imp: invalid magic")
	}
	wantHdrCRC := binary.LittleEndian.Uint16(hdr[0x28:0x2A])
	if impCheck16(hdr[:], 0x28) != wantHdrCRC {
		return nil, errors.New("imp: archive header CRC mismatch")
	}

	dirOff := int64(binary.LittleEndian.Uint32(hdr[4:8]))
	recCount := binary.LittleEndian.Uint32(hdr[8:12])
	flags := binary.LittleEndian.Uint16(hdr[0x26:0x28])
	if (flags & impUnsupportedFlags) != 0 {
		return nil, fmt.Errorf("imp: unsupported archive flags 0x%04X (encrypted or multi-volume)", flags)
	}
	if recCount > impMaxMembers {
		return nil, fmt.Errorf("imp: too many records (%d)", recCount)
	}
	if recCount == 0 {
		return &parsedIMP{flags: flags}, nil
	}

	if dirOff < impHeaderSize || dirOff+6 > size {
		return nil, errors.New("imp: directory offset out of bounds")
	}
	var tag [6]byte
	if _, err := r.ReadAt(tag[:], dirOff); err != nil {
		return nil, err
	}
	if !bytes.Equal(tag[:], impDirMagic[:]) {
		return nil, errors.New("imp: invalid directory chunk signature")
	}

	packedSize := size - dirOff
	if packedSize > impMaxDirPacked {
		packedSize = impMaxDirPacked
	}
	packed := make([]byte, packedSize)
	if _, err := r.ReadAt(packed, dirOff); err != nil {
		return nil, err
	}

	plain, chunkSizes, err := decodeDirectory(packed, recCount)
	if err != nil {
		return nil, err
	}

	members := make([]impMember, 0, recCount)
	chunk := 0
	chunkBase := 0
	pos := 0

	for i := uint32(0); i < recCount; i++ {
		for chunk < len(chunkSizes) && (chunkSizes[chunk]-pos) < impRecordSize {
			chunkBase += chunkSizes[chunk]
			chunk++
			pos = 0
		}
		if chunk >= len(chunkSizes) {
			return nil, errors.New("imp: directory ended before all records were read")
		}
		rec := plain[chunkBase+pos : chunkBase+chunkSizes[chunk]]
		ver := binary.LittleEndian.Uint16(rec[0:2]) & 0x0FFF
		if ver >= 0x010B {
			return nil, fmt.Errorf("imp: unsupported record version 0x%04X", ver)
		}
		nameLen := int(binary.LittleEndian.Uint16(rec[0x1A:0x1C]))
		extraLen := int(rec[0x0A])
		auxLen := int(binary.LittleEndian.Uint16(rec[0x18:0x1A]))
		recTotal := impRecordSize + nameLen + extraLen + auxLen
		if recTotal > len(rec) || nameLen > impMaxName {
			return nil, errors.New("imp: directory record exceeds chunk bounds")
		}
		wantRecCRC := binary.LittleEndian.Uint16(rec[0x24:0x26])
		if impCheck16(rec[:recTotal], 0x24) != wantRecCRC {
			return nil, fmt.Errorf("imp: directory record %d CRC mismatch", i)
		}

		streamBase := int64(binary.LittleEndian.Uint32(rec[4:8]))
		dosAttr := binary.LittleEndian.Uint16(rec[8:10])
		streamOff := int64(binary.LittleEndian.Uint32(rec[0x0C:0x10]))
		origSize := int64(binary.LittleEndian.Uint32(rec[0x10:0x14]))
		fileCRC := binary.LittleEndian.Uint32(rec[0x14:0x18])
		attr := rec[0x0B]
		dosTime := binary.LittleEndian.Uint16(rec[0x20:0x22])
		dosDate := binary.LittleEndian.Uint16(rec[0x22:0x24])
		isDir := (attr&0x01) != 0 || (dosAttr&0x10) != 0

		if !isDir && !(origSize == 0 && streamBase == 0) {
			if streamBase < impHeaderSize || streamBase+6 > size {
				return nil, errors.New("imp: solid stream offset out of bounds")
			}
			var stag [6]byte
			if _, err := r.ReadAt(stag[:], streamBase); err != nil {
				return nil, err
			}
			if stag[0] != 'I' || stag[1] != 'M' || stag[2] != 'P' {
				return nil, fmt.Errorf("imp: invalid solid stream signature at offset %d", streamBase)
			}
		}
		if origSize < 0 || origSize > impMaxDecoded {
			return nil, fmt.Errorf("imp: invalid member size %d", origSize)
		}

		rawName := rec[impRecordSize : impRecordSize+nameLen]
		if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
			rawName = rawName[:nul]
		}
		for _, c := range rawName {
			if c < 0x20 || c == 0x7F {
				return nil, fmt.Errorf("imp: invalid filename byte 0x%02X", c)
			}
		}
		name := strings.TrimLeft(strings.ReplaceAll(string(rawName), "\\", "/"), "/")
		if name == "" {
			return nil, errors.New("imp: empty member filename")
		}

		members = append(members, impMember{
			name:         name,
			isDir:        isDir,
			streamBase:   streamBase,
			streamOffset: streamOff,
			origSize:     origSize,
			crc32:        fileCRC,
			attr:         attr,
			modTime:      archtime.FromDOSParts(dosDate, dosTime),
			index:        int(i),
		})
		pos += recTotal
	}

	return &parsedIMP{flags: flags, members: members}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < impHeaderSize {
		return format.ProbeResult{}
	}
	var hdr [impHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(hdr[:4], impMagic[:]) {
		return format.ProbeResult{}
	}
	if impCheck16(hdr[:], 0x28) != binary.LittleEndian.Uint16(hdr[0x28:0x2A]) {
		return format.ProbeResult{}
	}
	flags := binary.LittleEndian.Uint16(hdr[0x26:0x28])
	if (flags & impUnsupportedFlags) != 0 {
		return format.ProbeResult{
			Confidence: format.ConfidenceHeuristic,
			Variant:    "IMP (encrypted/multi-volume)",
		}
	}
	if _, err := parseIMP(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "IMP 1.1",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseIMP(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(arc.members))
	for _, m := range arc.members {
		if m.isDir {
			out = append(out, format.Entry{
				Name:    m.name,
				IsDir:   true,
				ModTime: m.modTime,
			})
			continue
		}
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: -1,
			ModTime:        m.modTime,
			Method:         "IMP",
			CRC:            m.crc32,
			HasCRC:         true,
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	arc, err := parseIMP(r, size)
	if err != nil {
		return err
	}
	if len(arc.members) == 0 {
		return nil
	}

	// Emit directory entries and streamless empty files first; group regular
	// members by solid stream base so each solid stream is decoded once.
	groups := make(map[int64][]impMember)
	var bases []int64
	for _, m := range arc.members {
		if m.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    m.name,
				IsDir:   true,
				ModTime: m.modTime,
			}, nil); err != nil {
				return err
			}
			continue
		}
		if m.origSize == 0 && m.streamBase == 0 {
			if gotCRC := crc32.ChecksumIEEE(nil); gotCRC != m.crc32 {
				return fmt.Errorf("imp: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", m.name, gotCRC, m.crc32)
			}
			if err := sink.WriteEntry(format.Entry{
				Name:           m.name,
				Size:           0,
				CompressedSize: 0,
				ModTime:        m.modTime,
				Method:         "IMP",
				CRC:            m.crc32,
				HasCRC:         true,
			}, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		if _, ok := groups[m.streamBase]; !ok {
			bases = append(bases, m.streamBase)
		}
		groups[m.streamBase] = append(groups[m.streamBase], m)
	}
	sort.Slice(bases, func(i, j int) bool { return bases[i] < bases[j] })

	for _, base := range bases {
		grp := groups[base]
		sort.Slice(grp, func(i, j int) bool {
			if grp[i].streamOffset != grp[j].streamOffset {
				return grp[i].streamOffset < grp[j].streamOffset
			}
			return grp[i].index < grp[j].index
		})

		streamSize := size - base
		if streamSize < 6 {
			return errors.New("imp: solid stream truncated")
		}
		packed, err := archiveutil.ReadSlice(r, size, base, streamSize)
		if err != nil {
			return err
		}

		st := newIMPStream(packed, 6)
		for _, m := range grp {
			var plain []byte
			if m.origSize > 0 {
				var head [11]byte
				if err := st.readRange(m.streamOffset, head[:]); err != nil {
					return fmt.Errorf("imp: read in-stream header for %s: %w", m.name, err)
				}
				skip := int64(binary.LittleEndian.Uint16(head[4:6]))
				plain, err = archiveutil.AllocOutput(m.origSize)
				if err != nil {
					return fmt.Errorf("imp: %s: %w", m.name, err)
				}
				if err := st.readRange(m.streamOffset+11+skip, plain); err != nil {
					return fmt.Errorf("imp: decode %s: %w", m.name, err)
				}
				if (m.attr & 0x06) != 0 {
					width := 2
					if (m.attr & 0x04) != 0 {
						width = 4
					}
					impBranchConvert(plain, width)
				}
			}

			if gotCRC := crc32.ChecksumIEEE(plain); gotCRC != m.crc32 {
				return fmt.Errorf("imp: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", m.name, gotCRC, m.crc32)
			}

			entry := format.Entry{
				Name:           m.name,
				Size:           m.origSize,
				CompressedSize: -1,
				ModTime:        m.modTime,
				Method:         "IMP",
				CRC:            m.crc32,
				HasCRC:         true,
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(plain)); err != nil {
				return err
			}
		}
	}
	return nil
}
