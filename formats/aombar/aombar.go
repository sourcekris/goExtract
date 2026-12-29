package aombar

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"time"
	"unicode/utf16"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements Ensemble Studios / Age of Mythology / Age of Empires III
// BAR archive (.bar, magic "ESPN") extraction.
//
// Supports:
//   - Classic BAR v2/v3 (288-byte header, 32-bit file table offset at 284,
//     32-bit member offsets + 16-byte Win32 SYSTEMTIME + UTF-16LE paths)
//   - Definitive/Retold BAR v6 (296-byte header, 64-bit file table offset at
//     288, 64-bit member offsets + UTF-16LE paths + explicit compression flag)
//
// Supports both uncompressed (Store) and l33t/zlib-compressed members.
type Format struct{}

func (f *Format) ID() string           { return "aombar" }
func (f *Format) Name() string         { return "Age of Mythology BAR Archive" }
func (f *Format) Extensions() []string { return []string{"bar"} }
func (f *Format) Headerless() bool     { return false }

const (
	barMagic       = "ESPN"
	barID1         = 0x44332211 // 1144201745
	v2HeaderSize   = 288
	v6HeaderSize   = 296
	maxEntryCount  = 1_000_000
	maxTextByteLen = 4096
)

type barMember struct {
	entry        format.Entry
	offset       int64
	sizeInArc    int64
	isCompressed bool
}

func decodeUTF16LE(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	for len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	return string(utf16.Decode(u))
}

func parseSystemTime(b []byte) time.Time {
	if len(b) < 16 {
		return time.Time{}
	}
	year := int(binary.LittleEndian.Uint16(b[0:2]))
	month := int(binary.LittleEndian.Uint16(b[2:4]))
	day := int(binary.LittleEndian.Uint16(b[6:8]))
	hour := int(binary.LittleEndian.Uint16(b[8:10]))
	min := int(binary.LittleEndian.Uint16(b[10:12]))
	sec := int(binary.LittleEndian.Uint16(b[12:14]))
	if year < 1980 || year > 2100 || month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 59 {
		return time.Time{}
	}
	return time.Date(year, time.Month(month), day, hour, min, sec, 0, time.UTC)
}

func parseArchive(r io.ReaderAt, size int64) ([]barMember, uint32, error) {
	if size < v2HeaderSize {
		return nil, 0, fmt.Errorf("aombar: archive too small (%d bytes)", size)
	}
	var hdr [v6HeaderSize]byte
	hdrReadLen := v6HeaderSize
	if size < int64(hdrReadLen) {
		hdrReadLen = v2HeaderSize
	}
	if _, err := r.ReadAt(hdr[:hdrReadLen], 0); err != nil {
		return nil, 0, fmt.Errorf("aombar: read header: %w", err)
	}
	if string(hdr[0:4]) != barMagic {
		return nil, 0, fmt.Errorf("aombar: invalid magic")
	}
	version := binary.LittleEndian.Uint32(hdr[4:8])
	id1 := binary.LittleEndian.Uint32(hdr[8:12])
	if id1 != barID1 {
		return nil, version, fmt.Errorf("aombar: unexpected identifier 0x%08x", id1)
	}
	fileCount := binary.LittleEndian.Uint32(hdr[280:284])
	if fileCount > maxEntryCount {
		return nil, version, fmt.Errorf("aombar: unreasonable file count %d", fileCount)
	}

	switch version {
	case 2, 3:
		tableOff := int64(binary.LittleEndian.Uint32(hdr[284:288]))
		if tableOff < v2HeaderSize || tableOff >= size {
			return nil, version, fmt.Errorf("aombar: v%d file table offset %d out of bounds", version, tableOff)
		}
		return parseV2Table(r, size, version, fileCount, tableOff)
	case 6:
		if size < v6HeaderSize {
			return nil, version, fmt.Errorf("aombar: v6 archive too small (%d bytes)", size)
		}
		if binary.LittleEndian.Uint32(hdr[284:288]) != 0 {
			return nil, version, fmt.Errorf("aombar: unexpected v6 header field id2")
		}
		tableOff := int64(binary.LittleEndian.Uint64(hdr[288:296]))
		if tableOff < v6HeaderSize || tableOff >= size {
			return nil, version, fmt.Errorf("aombar: v6 file table offset %d out of bounds", tableOff)
		}
		return parseV6Table(r, size, version, fileCount, tableOff)
	default:
		return nil, version, fmt.Errorf("aombar: unsupported BAR version %d (supported: 2, 3, 6)", version)
	}
}

func parseV2Table(r io.ReaderAt, size int64, version, fileCount uint32, tableOff int64) ([]barMember, uint32, error) {
	pos := tableOff
	var u32 [4]byte
	if _, err := r.ReadAt(u32[:], pos); err != nil {
		return nil, version, fmt.Errorf("aombar: read root name len: %w", err)
	}
	pos += 4
	rootChars := binary.LittleEndian.Uint32(u32[:])
	rootBytes := int64(rootChars) * 2
	if rootBytes < 0 || rootBytes > maxTextByteLen || pos+rootBytes+4 > size {
		return nil, version, fmt.Errorf("aombar: invalid root name length %d", rootChars)
	}
	pos += rootBytes

	if _, err := r.ReadAt(u32[:], pos); err != nil {
		return nil, version, fmt.Errorf("aombar: read root file count: %w", err)
	}
	pos += 4
	if rootFileCount := binary.LittleEndian.Uint32(u32[:]); rootFileCount != fileCount {
		return nil, version, fmt.Errorf("aombar: file count mismatch (%d != %d)", rootFileCount, fileCount)
	}

	members := make([]barMember, 0, fileCount)
	// Per-entry fixed block (32 bytes):
	// [0..4]   offset (uint32)
	// [4..8]   sizeUncomp (int32)
	// [8..12]  sizeComp (int32)
	// [12..28] Win32 SYSTEMTIME (16 bytes)
	// [28..32] pathChars (uint32)
	var fixed [32]byte
	for i := uint32(0); i < fileCount; i++ {
		if pos+32 > size {
			return nil, version, fmt.Errorf("aombar: truncated v%d entry %d", version, i)
		}
		if _, err := r.ReadAt(fixed[:], pos); err != nil {
			return nil, version, fmt.Errorf("aombar: read entry %d: %w", i, err)
		}
		pos += 32

		contentOff := int64(binary.LittleEndian.Uint32(fixed[0:4]))
		uncompSize := int64(int32(binary.LittleEndian.Uint32(fixed[4:8])))
		compSize := int64(int32(binary.LittleEndian.Uint32(fixed[8:12])))
		modTime := parseSystemTime(fixed[12:28])
		pathChars := binary.LittleEndian.Uint32(fixed[28:32])
		pathBytes := int64(pathChars) * 2
		if pathBytes <= 0 || pathBytes > maxTextByteLen || pos+pathBytes > size {
			return nil, version, fmt.Errorf("aombar: invalid path length %d at entry %d", pathChars, i)
		}
		rawPath := make([]byte, int(pathBytes))
		if _, err := r.ReadAt(rawPath, pos); err != nil {
			return nil, version, fmt.Errorf("aombar: read path at entry %d: %w", i, err)
		}
		pos += pathBytes

		arcSize := compSize
		if arcSize < 0 || uncompSize < 0 || contentOff < v2HeaderSize || contentOff > size || arcSize > size-contentOff {
			return nil, version, fmt.Errorf("aombar: entry %d data [%d..%d) out of bounds", i, contentOff, contentOff+arcSize)
		}
		name, err := archiveutil.CleanName([]byte(decodeUTF16LE(rawPath)))
		if err != nil {
			return nil, version, fmt.Errorf("aombar: entry %d name: %w", i, err)
		}

		// Classic BAR v2/v3 may store l33t/l66t zlib payloads inline even when
		// uncompSize == compSize in the table (compression is self-describing).
		isComp := compSize != uncompSize
		if !isComp && arcSize >= 8 {
			var tag [4]byte
			if _, err := r.ReadAt(tag[:], contentOff); err == nil {
				if string(tag[:]) == "l33t" || string(tag[:]) == "l66t" {
					isComp = true
				}
			}
		}
		method := "Store"
		if isComp {
			method = "l33t"
		}
		members = append(members, barMember{
			entry: format.Entry{
				Name:           name,
				Size:           uncompSize,
				CompressedSize: arcSize,
				ModTime:        modTime,
				Method:         method,
			},
			offset:       contentOff,
			sizeInArc:    arcSize,
			isCompressed: isComp,
		})
	}
	return members, version, nil
}

func parseV6Table(r io.ReaderAt, size int64, version, fileCount uint32, tableOff int64) ([]barMember, uint32, error) {
	pos := tableOff
	var u32 [4]byte
	if _, err := r.ReadAt(u32[:], pos); err != nil {
		return nil, version, fmt.Errorf("aombar: read root name len: %w", err)
	}
	pos += 4
	rootChars := binary.LittleEndian.Uint32(u32[:])
	rootBytes := int64(rootChars) * 2
	if rootBytes <= 0 || rootBytes > maxTextByteLen || pos+rootBytes+4 > size {
		return nil, version, fmt.Errorf("aombar: invalid root name length %d", rootChars)
	}
	pos += rootBytes

	if _, err := r.ReadAt(u32[:], pos); err != nil {
		return nil, version, fmt.Errorf("aombar: read root file count: %w", err)
	}
	pos += 4
	if rootFileCount := binary.LittleEndian.Uint32(u32[:]); rootFileCount != fileCount {
		return nil, version, fmt.Errorf("aombar: file count mismatch (%d != %d)", rootFileCount, fileCount)
	}

	members := make([]barMember, 0, fileCount)
	var fixed [24]byte
	for i := uint32(0); i < fileCount; i++ {
		if pos+24 > size {
			return nil, version, fmt.Errorf("aombar: truncated entry %d", i)
		}
		if _, err := r.ReadAt(fixed[:], pos); err != nil {
			return nil, version, fmt.Errorf("aombar: read entry %d: %w", i, err)
		}
		pos += 24

		contentOff := int64(binary.LittleEndian.Uint64(fixed[0:8]))
		uncompSize := int64(int32(binary.LittleEndian.Uint32(fixed[8:12])))
		compSize := int64(int32(binary.LittleEndian.Uint32(fixed[12:16])))
		arcSize := int64(int32(binary.LittleEndian.Uint32(fixed[16:20])))
		pathChars := binary.LittleEndian.Uint32(fixed[20:24])
		pathBytes := int64(pathChars) * 2
		if pathBytes <= 0 || pathBytes > maxTextByteLen || pos+pathBytes+4 > size {
			return nil, version, fmt.Errorf("aombar: invalid path length %d at entry %d", pathChars, i)
		}
		rawPath := make([]byte, int(pathBytes))
		if _, err := r.ReadAt(rawPath, pos); err != nil {
			return nil, version, fmt.Errorf("aombar: read path at entry %d: %w", i, err)
		}
		pos += pathBytes

		if _, err := r.ReadAt(u32[:], pos); err != nil {
			return nil, version, fmt.Errorf("aombar: read flags at entry %d: %w", i, err)
		}
		pos += 4
		isComp := binary.LittleEndian.Uint32(u32[:]) != 0

		if contentOff < v6HeaderSize || arcSize < 0 || contentOff > size || arcSize > size-contentOff {
			return nil, version, fmt.Errorf("aombar: entry %d data [%d..%d) out of bounds", i, contentOff, contentOff+arcSize)
		}
		if uncompSize < 0 {
			return nil, version, fmt.Errorf("aombar: negative uncompressed size at entry %d", i)
		}
		name, err := archiveutil.CleanName([]byte(decodeUTF16LE(rawPath)))
		if err != nil {
			return nil, version, fmt.Errorf("aombar: entry %d name: %w", i, err)
		}
		method := "Store"
		if isComp {
			method = "l33t"
		}
		reportedComp := compSize
		if reportedComp <= 0 {
			reportedComp = arcSize
		}
		members = append(members, barMember{
			entry: format.Entry{
				Name:           name,
				Size:           uncompSize,
				CompressedSize: reportedComp,
				Method:         method,
			},
			offset:       contentOff,
			sizeInArc:    arcSize,
			isCompressed: isComp,
		})
	}
	return members, version, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < v2HeaderSize {
		return format.ProbeResult{}
	}
	var hdr [12]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if string(hdr[0:4]) != barMagic || binary.LittleEndian.Uint32(hdr[8:12]) != barID1 {
		return format.ProbeResult{}
	}
	_, ver, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("BAR v%d", ver),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(members))
	for _, m := range members {
		entries = append(entries, m.entry)
	}
	return entries, nil
}

func decodeL33t(raw []byte, expectedSize int64) ([]byte, error) {
	if len(raw) >= 8 && (string(raw[0:4]) == "l33t" || string(raw[0:4]) == "l66t") {
		decl := int64(binary.LittleEndian.Uint32(raw[4:8]))
		if _, err := archiveutil.CheckOutputSize(decl, archiveutil.DefaultMaxMemberBytes); err != nil {
			return nil, err
		}
		zr, err := zlib.NewReader(bytes.NewReader(raw[8:]))
		if err != nil {
			return nil, fmt.Errorf("aombar: l33t zlib open: %w", err)
		}
		defer zr.Close()
		out, err := io.ReadAll(io.LimitReader(zr, archiveutil.DefaultMaxMemberBytes+1))
		if err != nil {
			return nil, fmt.Errorf("aombar: l33t zlib decode: %w", err)
		}
		if int64(len(out)) > archiveutil.DefaultMaxMemberBytes {
			return nil, archiveutil.ErrSizeLimitExceeded
		}
		return out, nil
	}
	if len(raw) >= 2 && (raw[0]&0x0F) == 8 {
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err == nil {
			defer zr.Close()
			out, err := io.ReadAll(io.LimitReader(zr, archiveutil.DefaultMaxMemberBytes+1))
			if err == nil {
				if int64(len(out)) > archiveutil.DefaultMaxMemberBytes {
					return nil, archiveutil.ErrSizeLimitExceeded
				}
				return out, nil
			}
		}
	}
	return nil, fmt.Errorf("aombar: unsupported compressed member encoding (expected l33t/zlib, size %d)", expectedSize)
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.isCompressed {
			raw, err := archiveutil.ReadSlice(r, size, m.offset, m.sizeInArc)
			if err != nil {
				return fmt.Errorf("aombar: read %s: %w", m.entry.Name, err)
			}
			decoded, err := decodeL33t(raw, m.entry.Size)
			if err != nil {
				return fmt.Errorf("aombar: %s: %w", m.entry.Name, err)
			}
			entry := m.entry
			entry.Size = int64(len(decoded))
			if err := sink.WriteEntry(entry, bytes.NewReader(decoded)); err != nil {
				return err
			}
			continue
		}
		sr := io.NewSectionReader(r, m.offset, m.sizeInArc)
		if err := sink.WriteEntry(m.entry, sr); err != nil {
			return err
		}
	}
	return nil
}
