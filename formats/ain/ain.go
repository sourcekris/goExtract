package ain

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	ainMagic         = 0x21 // '!'
	ainHeaderSize    = 24
	ainHeaderXOR     = 0x5555
	ainMemberFixedSz = 29

	ainFlagEncrypted = 0x80
	ainFlagNextVol   = 0x40

	ainBlockStart    = 0x1000
	ainBlockEnd      = 0x0800
	ainBlockSplit    = 0x2000
	ainMaxHdrCompSz  = 16 << 20 // 16 MiB sanity limit for compressed member index
	ainMaxHdrPlainSz = 64 << 20 // 64 MiB sanity limit for decompressed member index
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Transas Marine AIN 2.x archives
// (.ain), supporting /m1 (Max), /m2 (Normal), /m3 (Fast), and /m4 (Store)
// across all solid-block access modes (/u1, /u2, /u3).
type Format struct{}

func (f *Format) ID() string           { return "ain" }
func (f *Format) Name() string         { return "AIN Archiver" }
func (f *Format) Extensions() []string { return []string{"ain"} }
func (f *Format) Headerless() bool     { return false }

type archiveHeader struct {
	method       byte // 1=max, 2=normal, 3=fast, 4=store
	access       byte // 1=/u1 slow(solid), 2=/u2 normal, 3=/u3 fast
	flags        byte // 0x80=encrypted, 0x40=has next volume
	volume       uint16
	numMembers   uint16
	dosTime      uint16
	dosDate      uint16
	memberHdrPos int64
	memberHdrSum uint16
}

type memberRecord struct {
	attr       byte
	dosTime    uint16
	dosDate    uint16
	origSize   int64
	compSize   int64
	dataPos    int64
	contOffset uint32
	blockFlags uint16
	blockSum   uint16
	name       string
}

type solidBlock struct {
	startIdx int
	endIdx   int
	dataPos  int64
	compSize int64
	sum16    uint16
	origSize int64
}

type parsedArchive struct {
	hdr     archiveHeader
	members []memberRecord
	blocks  []solidBlock
}

func sum16Bytes(b []byte) uint16 {
	var s uint16
	for _, v := range b {
		s += uint16(v)
	}
	return s
}

func parseArchiveHeader(r io.ReaderAt, size int64) (archiveHeader, error) {
	if size < ainHeaderSize {
		return archiveHeader{}, fmt.Errorf("ain: archive too small (%d bytes)", size)
	}
	var raw [ainHeaderSize]byte
	if _, err := r.ReadAt(raw[:], 0); err != nil {
		return archiveHeader{}, err
	}
	if raw[0] != ainMagic {
		return archiveHeader{}, fmt.Errorf("ain: invalid magic 0x%02x", raw[0])
	}
	method := raw[1] & 0x0F
	access := raw[1] >> 4
	if method < 1 || method > 4 || access > 3 {
		return archiveHeader{}, fmt.Errorf("ain: invalid method/access byte 0x%02x", raw[1])
	}
	if raw[2] != 0x00 {
		return archiveHeader{}, fmt.Errorf("ain: unexpected header byte[2]=0x%02x", raw[2])
	}
	if raw[3]&^byte(ainFlagEncrypted|ainFlagNextVol) != 0 {
		return archiveHeader{}, fmt.Errorf("ain: unknown flags 0x%02x", raw[3])
	}

	wantHdrSum := binary.LittleEndian.Uint16(raw[22:24])
	if sum16Bytes(raw[:22])^ainHeaderXOR != wantHdrSum {
		return archiveHeader{}, fmt.Errorf("ain: archive header checksum mismatch")
	}

	h := archiveHeader{
		method:       method,
		access:       access,
		flags:        raw[3],
		volume:       binary.LittleEndian.Uint16(raw[6:8]),
		numMembers:   binary.LittleEndian.Uint16(raw[8:10]),
		dosTime:      binary.LittleEndian.Uint16(raw[10:12]),
		dosDate:      binary.LittleEndian.Uint16(raw[12:14]),
		memberHdrPos: int64(binary.LittleEndian.Uint32(raw[14:18])),
		memberHdrSum: binary.LittleEndian.Uint16(raw[18:20]),
	}
	if h.memberHdrPos < ainHeaderSize || h.memberHdrPos > size {
		return archiveHeader{}, fmt.Errorf("ain: member header offset %d out of bounds (size %d)", h.memberHdrPos, size)
	}
	if h.numMembers > 0 && h.memberHdrPos == size {
		return archiveHeader{}, fmt.Errorf("ain: missing member header block")
	}
	return h, nil
}

func readMemberIndexBytes(r io.ReaderAt, size int64, h archiveHeader) ([]byte, error) {
	mhLen := size - h.memberHdrPos
	if mhLen < 0 || mhLen > ainMaxHdrCompSz {
		return nil, fmt.Errorf("ain: member header block size %d out of range", mhLen)
	}
	buf := make([]byte, mhLen)
	if _, err := r.ReadAt(buf, h.memberHdrPos); err != nil {
		return nil, err
	}
	if h.numMembers > 0 || mhLen > 0 {
		if sum16Bytes(buf) != h.memberHdrSum {
			return nil, fmt.Errorf("ain: member header checksum mismatch (got 0x%04x, want 0x%04x)", sum16Bytes(buf), h.memberHdrSum)
		}
	}
	return buf, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseArchiveHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	if _, err := readMemberIndexBytes(r, size, h); err != nil {
		return format.ProbeResult{}
	}
	variant := methodName(h.method)
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variant}
}

func methodName(m byte) string {
	switch m {
	case 1:
		return "AIN /m1"
	case 2:
		return "AIN /m2"
	case 3:
		return "AIN /m3"
	case 4:
		return "Store"
	default:
		return fmt.Sprintf("AIN /m%d", m)
	}
}

func parseArchive(r io.ReaderAt, size int64) (*parsedArchive, error) {
	h, err := parseArchiveHeader(r, size)
	if err != nil {
		return nil, err
	}
	mhComp, err := readMemberIndexBytes(r, size, h)
	if err != nil {
		return nil, err
	}
	if (h.flags & ainFlagEncrypted) != 0 {
		return nil, fmt.Errorf("ain: encrypted archives are not supported")
	}

	arc := &parsedArchive{hdr: h}
	if h.numMembers == 0 {
		return arc, nil
	}

	maxPlain := int64(h.numMembers)*300 + 65536
	if maxPlain > ainMaxHdrPlainSz {
		maxPlain = ainMaxHdrPlainSz
	}
	mhPlain, err := decodeAIN2(mhComp, maxPlain)
	if err != nil {
		return nil, fmt.Errorf("ain: failed to decompress member headers: %w", err)
	}

	members := make([]memberRecord, 0, h.numMembers)
	pos := 0
	for i := 0; i < int(h.numMembers); i++ {
		if pos+ainMemberFixedSz > len(mhPlain) {
			return nil, fmt.Errorf("ain: truncated member header %d", i)
		}
		m := memberRecord{
			attr:       mhPlain[pos],
			dosTime:    binary.LittleEndian.Uint16(mhPlain[pos+1 : pos+3]),
			dosDate:    binary.LittleEndian.Uint16(mhPlain[pos+3 : pos+5]),
			origSize:   int64(binary.LittleEndian.Uint32(mhPlain[pos+5 : pos+9])),
			compSize:   int64(binary.LittleEndian.Uint32(mhPlain[pos+9 : pos+13])),
			dataPos:    int64(binary.LittleEndian.Uint32(mhPlain[pos+13 : pos+17])),
			contOffset: binary.LittleEndian.Uint32(mhPlain[pos+17 : pos+21]),
			blockFlags: binary.LittleEndian.Uint16(mhPlain[pos+21 : pos+23]),
			blockSum:   binary.LittleEndian.Uint16(mhPlain[pos+27 : pos+29]),
		}
		pos += ainMemberFixedSz

		nul := bytes.IndexByte(mhPlain[pos:], 0)
		if nul < 0 {
			return nil, fmt.Errorf("ain: unterminated filename in member %d", i)
		}
		m.name = strings.ReplaceAll(string(mhPlain[pos:pos+nul]), "\\", "/")
		pos += nul + 1
		// AIN always writes one trailing byte (0x00) after the NUL terminator.
		if pos < len(mhPlain) {
			pos++
		}
		members = append(members, m)
	}

	// Group sequential members into their solid blocks.
	var blocks []solidBlock
	for i := 0; i < len(members); {
		if (members[i].blockFlags & ainBlockStart) == 0 {
			return nil, fmt.Errorf("ain: member %d (%q) missing solid block start flag", i, members[i].name)
		}
		end := i
		var origTotal int64
		for {
			origTotal += members[end].origSize
			if (members[end].blockFlags & ainBlockEnd) != 0 {
				break
			}
			end++
			if end >= len(members) {
				return nil, fmt.Errorf("ain: unclosed solid block starting at member %d", i)
			}
		}

		dataPos := members[i].dataPos
		compSize := members[end].compSize
		if dataPos < ainHeaderSize || compSize < 0 || dataPos+compSize > h.memberHdrPos {
			return nil, fmt.Errorf("ain: block %d data range [%d, %d) out of bounds (member headers at %d)", len(blocks), dataPos, dataPos+compSize, h.memberHdrPos)
		}

		blocks = append(blocks, solidBlock{
			startIdx: i,
			endIdx:   end,
			dataPos:  dataPos,
			compSize: compSize,
			sum16:    members[end].blockSum,
			origSize: origTotal,
		})
		i = end + 1
	}

	arc.members = members
	arc.blocks = blocks
	return arc, nil
}

func memberToEntry(m memberRecord, method byte) format.Entry {
	standalone := (m.blockFlags & (ainBlockStart | ainBlockEnd)) == (ainBlockStart | ainBlockEnd)
	compSize := int64(-1)
	var crc uint32
	hasCRC := false
	if standalone {
		compSize = m.compSize
		crc = uint32(m.blockSum)
		hasCRC = true
	}
	var modTime time.Time
	if m.dosDate != 0 || m.dosTime != 0 {
		modTime = archtime.FromDOSParts(m.dosDate, m.dosTime)
	}
	return format.Entry{
		Name:           m.name,
		Size:           m.origSize,
		CompressedSize: compSize,
		ModTime:        modTime,
		Method:         methodName(method),
		CRC:            crc,
		HasCRC:         hasCRC,
		IsDir:          (m.attr&0x10) != 0 && m.origSize == 0,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, len(arc.members))
	for i, m := range arc.members {
		entries[i] = memberToEntry(m, arc.hdr.method)
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arc, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	if (arc.hdr.flags&ainFlagNextVol) != 0 || arc.hdr.volume != 0 {
		return fmt.Errorf("ain: multi-volume archives are not supported")
	}
	for _, m := range arc.members {
		if (m.blockFlags&ainBlockSplit) != 0 || m.contOffset != 0 {
			return fmt.Errorf("ain: multi-volume split member %q is not supported", m.name)
		}
	}

	for bIdx, blk := range arc.blocks {
		comp := make([]byte, blk.compSize)
		if blk.compSize > 0 {
			if _, err := r.ReadAt(comp, blk.dataPos); err != nil {
				return fmt.Errorf("ain: read block %d: %w", bIdx, err)
			}
		}
		if sum16Bytes(comp) != blk.sum16 {
			return fmt.Errorf("ain: block %d checksum mismatch (got 0x%04x, want 0x%04x)", bIdx, sum16Bytes(comp), blk.sum16)
		}

		var plain []byte
		if arc.hdr.method == 4 {
			if blk.compSize != blk.origSize {
				return fmt.Errorf("ain: stored block %d size mismatch (comp=%d, orig=%d)", bIdx, blk.compSize, blk.origSize)
			}
			plain = comp
		} else if blk.compSize == 0 && blk.origSize == 0 {
			plain = nil
		} else {
			plain, err = decodeAIN2(comp, blk.origSize)
			if err != nil {
				return fmt.Errorf("ain: decompress block %d: %w", bIdx, err)
			}
			if int64(len(plain)) != blk.origSize {
				return fmt.Errorf("ain: block %d decompressed size mismatch (got %d, want %d)", bIdx, len(plain), blk.origSize)
			}
		}

		var off int64
		for i := blk.startIdx; i <= blk.endIdx; i++ {
			m := arc.members[i]
			entry := memberToEntry(m, arc.hdr.method)
			if entry.IsDir {
				if err := sink.WriteEntry(entry, nil); err != nil {
					return err
				}
				continue
			}
			slice := plain[off : off+m.origSize]
			off += m.origSize
			if err := sink.WriteEntry(entry, bytes.NewReader(slice)); err != nil {
				return err
			}
		}
	}

	return nil
}
