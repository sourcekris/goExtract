package bar

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements SunOS 4 backup archive (.bar) extraction.
//
// Layout (512-byte blocks, per illumos/Solaris cpio.h & cpio.c):
//   - Block 0: Volume header with bar_magic[0] == 'V' at offset 65,
//     volume_num at offset 67..71, compressed flag ('1'/'0') at offset 71,
//     and TAR-style octal checksum at offset 48..56.
//   - Subsequent blocks: 512-byte file headers (mode[8], uid[8], gid[8],
//     size[12], mtime[12], chksum[8], rdev[8], linkflag[1], bar_magic[2],
//     volume_num[4], compressed[1], date[12], NUL-terminated path at 84..512),
//     each followed by ceil(size/512)*512 data bytes, terminated by a zero block.
type Format struct{}

func (f *Format) ID() string           { return "bar" }
func (f *Format) Name() string         { return "SunOS BAR Archive" }
func (f *Format) Extensions() []string { return []string{"bar"} }
func (f *Format) Headerless() bool     { return false }

const (
	blockSize      = 512
	barVolumeMagic = 'V'
)

type barHeader struct {
	mode       uint32
	size       int64
	mtime      int64
	linkFlag   byte
	magic0     byte
	volumeNum  string
	compressed bool
	name       string
}

func isZeroBlock(blk []byte) bool {
	for _, b := range blk {
		if b != 0 {
			return false
		}
	}
	return true
}

func parseOctal(raw []byte) (int64, bool) {
	if nul := bytes.IndexByte(raw, 0); nul >= 0 {
		raw = raw[:nul]
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0, true
	}
	v, err := strconv.ParseInt(s, 8, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func verifyBlockChecksum(blk []byte) bool {
	if len(blk) < blockSize {
		return false
	}
	want, ok := parseOctal(blk[48:56])
	if !ok {
		return false
	}
	// Reject empty/blank checksum fields.
	if strings.TrimSpace(strings.TrimRight(string(blk[48:56]), "\x00")) == "" {
		return false
	}
	var unsignedSum, signedSum int64
	for i := 0; i < blockSize; i++ {
		b := blk[i]
		if i >= 48 && i < 56 {
			b = ' '
		}
		unsignedSum += int64(b)
		signedSum += int64(int8(b))
	}
	return want == unsignedSum || want == signedSum
}

func parseHeaderBlock(blk []byte) (barHeader, error) {
	if len(blk) < blockSize {
		return barHeader{}, fmt.Errorf("bar: truncated header block")
	}
	if !verifyBlockChecksum(blk) {
		return barHeader{}, fmt.Errorf("bar: header checksum mismatch")
	}
	modeRaw := blk[0:8]
	// SunOS bar writes mode with an optional leading space/char at mode[0]
	modeVal, ok := parseOctal(modeRaw)
	if !ok {
		modeVal, ok = parseOctal(blk[1:8])
		if !ok {
			return barHeader{}, fmt.Errorf("bar: invalid octal mode")
		}
	}
	sizeVal, ok := parseOctal(blk[24:36])
	if !ok {
		return barHeader{}, fmt.Errorf("bar: invalid octal size")
	}
	mtimeVal, ok := parseOctal(blk[36:48])
	if !ok {
		return barHeader{}, fmt.Errorf("bar: invalid octal mtime")
	}
	volRaw := blk[67:71]
	if nul := bytes.IndexByte(volRaw, 0); nul >= 0 {
		volRaw = volRaw[:nul]
	}
	nameRaw := blk[84:blockSize]
	if nul := bytes.IndexByte(nameRaw, 0); nul >= 0 {
		nameRaw = nameRaw[:nul]
	}
	return barHeader{
		mode:       uint32(modeVal),
		size:       sizeVal,
		mtime:      mtimeVal,
		linkFlag:   blk[64],
		magic0:     blk[65],
		volumeNum:  strings.TrimSpace(string(volRaw)),
		compressed: blk[71] == '1',
		name:       string(nameRaw),
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < blockSize*2 {
		return format.ProbeResult{}
	}
	var blk [blockSize]byte
	if _, err := r.ReadAt(blk[:], 0); err != nil {
		return format.ProbeResult{}
	}
	// Block 0 must be a valid SunOS BAR volume header: bar_magic == "V\x00"
	// and compressed flag in {'0', '1', 0, ' '}.
	if blk[65] != barVolumeMagic || (blk[66] != 0 && blk[66] != ' ') {
		return format.ProbeResult{}
	}
	if blk[71] != '0' && blk[71] != '1' && blk[71] != 0 && blk[71] != ' ' {
		return format.ProbeResult{}
	}
	vhdr, err := parseHeaderBlock(blk[:])
	if err != nil {
		return format.ProbeResult{}
	}
	if vhdr.volumeNum == "" {
		return format.ProbeResult{}
	}
	// Validate the second block: either a valid file header or an EOF zero block.
	var blk1 [blockSize]byte
	if _, err := r.ReadAt(blk1[:], blockSize); err != nil {
		return format.ProbeResult{}
	}
	if !isZeroBlock(blk1[:]) {
		fhdr, err := parseHeaderBlock(blk1[:])
		if err != nil || fhdr.magic0 != 0 || fhdr.name == "" {
			return format.ProbeResult{}
		}
	}
	variant := "SunOS BAR"
	if vhdr.compressed {
		variant = "SunOS BAR (compressed)"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

type barMember struct {
	entry      format.Entry
	dataOffset int64
	storedSize int64
	compressed bool
	isSpecial  bool
}

func parseArchive(r io.ReaderAt, size int64) ([]barMember, error) {
	if size < blockSize {
		return nil, fmt.Errorf("bar: archive too small (%d bytes)", size)
	}
	var blk [blockSize]byte
	if _, err := r.ReadAt(blk[:], 0); err != nil {
		return nil, fmt.Errorf("bar: read volume header: %w", err)
	}
	if blk[65] != barVolumeMagic {
		return nil, fmt.Errorf("bar: missing volume header magic 'V'")
	}
	vhdr, err := parseHeaderBlock(blk[:])
	if err != nil {
		return nil, fmt.Errorf("bar: volume header: %w", err)
	}

	var members []barMember
	off := int64(blockSize)
	for off+blockSize <= size {
		if _, err := r.ReadAt(blk[:], off); err != nil {
			return nil, fmt.Errorf("bar: read file header at %d: %w", off, err)
		}
		if blk[0] == 0 || isZeroBlock(blk[:]) {
			break
		}
		// Skip continuation volume headers if present in concatenated volumes.
		if blk[65] == barVolumeMagic {
			off += blockSize
			continue
		}
		fhdr, err := parseHeaderBlock(blk[:])
		if err != nil {
			return nil, fmt.Errorf("bar: file header at %d: %w", off, err)
		}
		off += blockSize

		dataBlocks := (fhdr.size + blockSize - 1) / blockSize
		paddedSize := dataBlocks * blockSize
		if fhdr.size < 0 || off+fhdr.size > size {
			return nil, fmt.Errorf("bar: member %q exceeds archive size", fhdr.name)
		}

		isDir := fhdr.linkFlag == '5' || strings.HasSuffix(fhdr.name, "/") || (fhdr.mode&0o170000) == 0o040000
		isSpecial := fhdr.linkFlag == '1' || fhdr.linkFlag == '2' ||
			fhdr.linkFlag == '3' || fhdr.linkFlag == '4' || fhdr.linkFlag == '6'

		if !isSpecial {
			cleanName, err := archiveutil.CleanName([]byte(strings.TrimRight(fhdr.name, "/")))
			if err == nil {
				var modTime time.Time
				if fhdr.mtime > 0 {
					modTime = time.Unix(fhdr.mtime, 0).UTC()
				}
				method := "Store"
				outSize := fhdr.size
				if vhdr.compressed && !isDir && fhdr.size >= 3 {
					var zMagic [2]byte
					if _, err := r.ReadAt(zMagic[:], off); err == nil && zMagic[0] == 0x1F && zMagic[1] == 0x9D {
						method = "LZW (.Z)"
						outSize = -1
					}
				}
				members = append(members, barMember{
					entry: format.Entry{
						Name:           cleanName,
						Size:           outSize,
						CompressedSize: fhdr.size,
						ModTime:        modTime,
						Method:         method,
						IsDir:          isDir,
					},
					dataOffset: off,
					storedSize: fhdr.size,
					compressed: method == "LZW (.Z)",
				})
			}
		}

		if paddedSize < fhdr.size {
			return nil, fmt.Errorf("bar: size overflow")
		}
		off += paddedSize
	}
	return members, nil
}

func decompressUnixZ(data []byte) ([]byte, error) {
	if len(data) < 4 || data[0] != 0x1F || data[1] != 0x9D {
		return nil, fmt.Errorf("bar: invalid Unix compress (.Z) header")
	}
	if (data[2] & 0x60) != 0 {
		return nil, fmt.Errorf("bar: invalid .Z flags 0x%02x", data[2])
	}
	maxBits := int(data[2] & 0x1F)
	if maxBits < 9 || maxBits > 16 {
		return nil, fmt.Errorf("bar: unsupported .Z maxBits %d", maxBits)
	}
	blockMode := (data[2] & 0x80) != 0
	cfg := lzwstd.UnixCompressConfig(maxBits, archiveutil.DefaultMaxMemberBytes+1)
	if !blockMode {
		cfg.ClearCode = -1
		cfg.FirstDynCode = 256
	}
	var out bytes.Buffer
	if err := lzwstd.Decode(bytes.NewReader(data[3:]), &out, cfg); err != nil {
		return nil, fmt.Errorf("bar: lzw decode: %w", err)
	}
	if int64(out.Len()) > archiveutil.DefaultMaxMemberBytes {
		return nil, archiveutil.ErrSizeLimitExceeded
	}
	return out.Bytes(), nil
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(members))
	for _, m := range members {
		entries = append(entries, m.entry)
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.entry.IsDir {
			if err := sink.WriteEntry(m.entry, nil); err != nil {
				return err
			}
			continue
		}
		if m.compressed {
			raw, err := archiveutil.ReadSlice(r, size, m.dataOffset, m.storedSize)
			if err != nil {
				return fmt.Errorf("bar: read %s: %w", m.entry.Name, err)
			}
			decoded, err := decompressUnixZ(raw)
			if err != nil {
				return fmt.Errorf("bar: %s: %w", m.entry.Name, err)
			}
			entry := m.entry
			entry.Size = int64(len(decoded))
			if err := sink.WriteEntry(entry, bytes.NewReader(decoded)); err != nil {
				return err
			}
			continue
		}
		sr := io.NewSectionReader(r, m.dataOffset, m.storedSize)
		if err := sink.WriteEntry(m.entry, sr); err != nil {
			return err
		}
	}
	return nil
}
