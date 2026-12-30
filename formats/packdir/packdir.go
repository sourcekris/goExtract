// Package packdir implements extraction for Acorn RISC OS PackDir ("PACK\x00")
// recursive directory archives using Store and 12–16-bit LZD/LZW compression.
package packdir

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic      = "PACK\x00"
	maxDepth   = 32
	maxEntries = 100000
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Acorn RISC OS PackDir archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "packdir" }
func (f *Format) Name() string         { return "Acorn RISC OS PackDir" }
func (f *Format) Extensions() []string { return []string{"pkd", "pak"} }
func (f *Format) Headerless() bool     { return false }

type item struct {
	name       string
	isDir      bool
	compressed bool
	origLen    int64
	cmprPos    int64
	cmprLen    int64
	modTime    time.Time
}

func riscosTime(loadAddr, execAddr uint32) time.Time {
	if (loadAddr & 0xfff00000) != 0xfff00000 {
		return time.Time{}
	}
	cs := (uint64(loadAddr&0xff) << 32) | uint64(execAddr)
	const riscEpochOffset = 2208988800
	secs := cs / 100
	if secs <= riscEpochOffset {
		return time.Time{}
	}
	return time.Unix(int64(secs-riscEpochOffset), int64((cs%100)*10_000_000)).UTC()
}

func rootBaseName(raw string) string {
	// RISC OS root names look like "ADFS::Disc.$.Dir.!App"; take the last segment.
	if idx := strings.LastIndexAny(raw, ".:"); idx >= 0 && idx+1 < len(raw) {
		return raw[idx+1:]
	}
	return raw
}

func readCString(r io.ReaderAt, size, pos int64) (string, int64, error) {
	rem := size - pos
	if rem <= 0 {
		return "", 0, fmt.Errorf("packdir: unexpected EOF reading name")
	}
	maxRead := int64(256)
	if rem < maxRead {
		maxRead = rem
	}
	buf, err := archiveutil.ReadSlice(r, size, pos, maxRead)
	if err != nil {
		return "", 0, err
	}
	nul := bytes.IndexByte(buf, 0)
	if nul <= 0 {
		return "", 0, fmt.Errorf("packdir: missing or empty name at %d", pos)
	}
	return string(buf[:nul]), int64(nul + 1), nil
}

func parseObject(r io.ReaderAt, size int64, pos int64, level int, dirStack []string, out *[]item) (int64, error) {
	if level >= maxDepth {
		return 0, fmt.Errorf("packdir: directory nesting too deep")
	}
	if len(*out) >= maxEntries {
		return 0, fmt.Errorf("packdir: too many entries")
	}
	start := pos
	rawName, nameConsumed, err := readCString(r, size, pos)
	if err != nil {
		return 0, err
	}
	pos += nameConsumed

	hdrBytes := int64(16)
	if level > 0 {
		hdrBytes = 20
	}
	if pos+hdrBytes > size {
		return 0, fmt.Errorf("packdir: truncated object header at %d", start)
	}
	var hdr [20]byte
	if _, err := r.ReadAt(hdr[:hdrBytes], pos); err != nil {
		return 0, err
	}
	pos += hdrBytes

	loadAddr := binary.LittleEndian.Uint32(hdr[0:4])
	execAddr := binary.LittleEndian.Uint32(hdr[4:8])
	lengthRaw := int64(binary.LittleEndian.Uint32(hdr[8:12]))
	// hdr[12:16] = RISC OS attributes
	objType := uint32(1)
	if level > 0 {
		objType = binary.LittleEndian.Uint32(hdr[16:20])
	}
	if objType > 1 {
		return 0, fmt.Errorf("packdir: unsupported object type %d at %d", objType, start)
	}

	compName := rawName
	if level == 0 {
		compName = rootBaseName(rawName)
	}
	// RISC OS uses '/' inside filenames (equivalent to '.' on POSIX); replace with '.'.
	compName = strings.ReplaceAll(compName, "/", ".")
	pathParts := append(append([]string(nil), dirStack...), compName)
	cleanPath, err := archiveutil.CleanName([]byte(strings.Join(pathParts, "/")))
	if err != nil || cleanPath == "" {
		return 0, fmt.Errorf("packdir: invalid path %q", rawName)
	}
	modTime := riscosTime(loadAddr, execAddr)

	if objType == 1 {
		// Directory
		*out = append(*out, item{
			name:    cleanPath,
			isDir:   true,
			modTime: modTime,
		})
		if lengthRaw < 0 || lengthRaw > maxEntries {
			return 0, fmt.Errorf("packdir: invalid child count %d", lengthRaw)
		}
		nextStack := append(append([]string(nil), dirStack...), compName)
		for i := int64(0); i < lengthRaw; i++ {
			if pos >= size {
				return 0, fmt.Errorf("packdir: truncated directory %q", cleanPath)
			}
			consumed, err := parseObject(r, size, pos, level+1, nextStack, out)
			if err != nil {
				return 0, err
			}
			pos += consumed
		}
		return pos - start, nil
	}

	// Regular file
	if pos+4 > size {
		return 0, fmt.Errorf("packdir: truncated file length at %d", pos)
	}
	var cBuf [4]byte
	if _, err := r.ReadAt(cBuf[:], pos); err != nil {
		return 0, err
	}
	pos += 4
	cmprRaw := binary.LittleEndian.Uint32(cBuf[:])
	compressed := cmprRaw != 0xffffffff
	cmprLen := int64(cmprRaw)
	if !compressed {
		cmprLen = lengthRaw
	}
	if cmprLen < 0 || pos+cmprLen > size {
		return 0, fmt.Errorf("packdir: file %q payload exceeds archive bounds", cleanPath)
	}
	*out = append(*out, item{
		name:       cleanPath,
		isDir:      false,
		compressed: compressed,
		origLen:    lengthRaw,
		cmprPos:    pos,
		cmprLen:    cmprLen,
		modTime:    modTime,
	})
	pos += cmprLen
	return pos - start, nil
}

func parseArchive(r io.ReaderAt, size int64) (int, []item, error) {
	if size < 26 {
		return 0, nil, fmt.Errorf("packdir: archive too short")
	}
	var head [9]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return 0, nil, err
	}
	if string(head[0:5]) != magic {
		return 0, nil, fmt.Errorf("packdir: invalid magic")
	}
	maxBitsRaw := binary.LittleEndian.Uint32(head[5:9])
	if maxBitsRaw > 4 {
		return 0, nil, fmt.Errorf("packdir: unsupported maxBits offset %d", maxBitsRaw)
	}
	maxBits := int(12 + maxBitsRaw)
	var items []item
	if _, err := parseObject(r, size, 9, 0, nil, &items); err != nil {
		return 0, nil, err
	}
	if len(items) == 0 {
		return 0, nil, fmt.Errorf("packdir: empty archive")
	}
	return maxBits, items, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 26 {
		return format.ProbeResult{}
	}
	var head [9]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if string(head[0:5]) != magic {
		return format.ProbeResult{}
	}
	maxBitsRaw := binary.LittleEndian.Uint32(head[5:9])
	if maxBitsRaw > 4 {
		return format.ProbeResult{}
	}
	rawName, nameConsumed, err := readCString(r, size, 9)
	if err != nil || len(rawName) == 0 {
		return format.ProbeResult{}
	}
	for i := 0; i < len(rawName); i++ {
		if rawName[i] < 0x20 || rawName[i] > 0x7e {
			return format.ProbeResult{}
		}
	}
	hdrPos := 9 + nameConsumed
	if hdrPos+16 > size {
		return format.ProbeResult{}
	}
	var hdr [16]byte
	if _, err := r.ReadAt(hdr[:], hdrPos); err != nil {
		return format.ProbeResult{}
	}
	childCount := int64(binary.LittleEndian.Uint32(hdr[8:12]))
	if childCount < 0 || childCount > maxEntries {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("LZW-%d", int(12+maxBitsRaw)),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	maxBits, items, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(items))
	for i, it := range items {
		meth := "Store"
		if it.compressed {
			meth = fmt.Sprintf("PackDir-LZW%d", maxBits)
		}
		out[i] = format.Entry{
			Name:           it.name,
			Size:           it.origLen,
			CompressedSize: it.cmprLen,
			ModTime:        it.modTime,
			Method:         meth,
			IsDir:          it.isDir,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	maxBits, items, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, it := range items {
		if it.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    it.name,
				ModTime: it.modTime,
				IsDir:   true,
			}, nil); err != nil {
				return err
			}
			continue
		}
		if _, err := archiveutil.CheckOutputSize(it.origLen, 0); err != nil {
			return fmt.Errorf("packdir: %s: %w", it.name, err)
		}
		comp, err := archiveutil.ReadSlice(r, size, it.cmprPos, it.cmprLen)
		if err != nil {
			return fmt.Errorf("packdir: %s: %w", it.name, err)
		}
		var raw []byte
		meth := "Store"
		if it.compressed {
			meth = fmt.Sprintf("PackDir-LZW%d", maxBits)
			cfg := lzwstd.ZooLZDConfig(it.origLen)
			cfg.MaxBits = maxBits
			var buf bytes.Buffer
			if it.origLen > 0 {
				buf.Grow(int(it.origLen))
			}
			if err := lzwstd.Decode(bytes.NewReader(comp), &buf, cfg); err != nil {
				return fmt.Errorf("packdir: %s: lzw decode: %w", it.name, err)
			}
			raw = buf.Bytes()
		} else {
			raw = comp
		}
		if int64(len(raw)) != it.origLen {
			return fmt.Errorf("packdir: %s: size mismatch (got %d, want %d)", it.name, len(raw), it.origLen)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           it.name,
			Size:           it.origLen,
			CompressedSize: it.cmprLen,
			ModTime:        it.modTime,
			Method:         meth,
		}, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
