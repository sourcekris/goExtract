// Package tlzrw1 implements extraction for TLzrw1 / "!HZL" LH1-compressed files
// and K-Chess Elite (.ARK) multi-member archives.
package tlzrw1

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	maxOrigSize  = 10_000_000
	minMemberLen = 12
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for TLzrw1 / !HZL compressed files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "tlzrw1" }
func (f *Format) Name() string         { return "TLzrw1 LZH Compressed File (!HZL)" }
func (f *Format) Extensions() []string { return []string{"hzl", "ark"} }
func (f *Format) Headerless() bool     { return false }

func validExtChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func detectVariant(r io.ReaderAt, size int64) (int, error) {
	if size < 9 {
		return 0, fmt.Errorf("tlzrw1: file too short")
	}
	var head [32]byte
	nRead := int64(len(head))
	if size < nRead {
		nRead = size
	}
	if _, err := r.ReadAt(head[:nRead], 0); err != nil {
		return 0, err
	}
	if string(head[0:4]) != "!HZL" {
		return 0, fmt.Errorf("tlzrw1: invalid signature")
	}

	// Check Variant 3 (K-Chess Elite .ARK multi-member).
	fnlen := int(head[4])
	if fnlen >= 8 && fnlen <= 12 && int64(5+fnlen+10) <= size && int64(5+fnlen+10) <= nRead {
		if head[5+fnlen-4] == '.' {
			attr := binary.LittleEndian.Uint16(head[5+fnlen : 7+fnlen])
			origLen := binary.LittleEndian.Uint32(head[11+fnlen : 15+fnlen])
			if (attr == 0x20 || attr == 0x00) && origLen <= maxOrigSize {
				return 3, nil
			}
		}
	}

	// Check Variant 2 (single file with 4-byte ".EXT" tag at offset 8).
	origLen := binary.LittleEndian.Uint32(head[4:8])
	if origLen > maxOrigSize {
		return 0, fmt.Errorf("tlzrw1: original length %d exceeds limit", origLen)
	}
	if nRead >= 12 && head[8] == '.' {
		ok := true
		for i := 9; i < 12; i++ {
			if head[i] == 0 {
				break
			}
			if !validExtChar(head[i]) {
				ok = false
				break
			}
		}
		if ok && size >= 12 {
			return 2, nil
		}
	}
	return 1, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	v, err := detectVariant(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("!HZL v%d", v),
	}
}

func singleOutName(origName, ext string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		base = "output"
	} else if dot := strings.LastIndexByte(base, '.'); dot > 0 {
		base = base[:dot]
	}
	if ext != "" {
		return base + "." + strings.ToLower(ext)
	}
	return base + ".out"
}

type decodedMember struct {
	entry format.Entry
	data  []byte
}

func decodeAll(r io.ReaderAt, size int64, origName string) ([]decodedMember, error) {
	v, err := detectVariant(r, size)
	if err != nil {
		return nil, err
	}

	if v == 1 || v == 2 {
		var hdr [12]byte
		hdrLen := int64(8)
		if v == 2 {
			hdrLen = 12
		}
		if _, err := r.ReadAt(hdr[:hdrLen], 0); err != nil {
			return nil, err
		}
		origLen := int64(binary.LittleEndian.Uint32(hdr[4:8]))
		if _, err := archiveutil.CheckOutputSize(origLen, 0); err != nil {
			return nil, fmt.Errorf("tlzrw1: %w", err)
		}
		ext := ""
		if v == 2 {
			rawExt := hdr[9:12]
			if idx := bytes.IndexByte(rawExt, 0); idx >= 0 {
				rawExt = rawExt[:idx]
			}
			ext = string(rawExt)
		}
		var out bytes.Buffer
		cmprLen := size - hdrLen
		if origLen > 0 {
			src := io.NewSectionReader(r, hdrLen, cmprLen)
			if err := lzhuf.DecodeLH1(src, &out, origLen); err != nil {
				return nil, fmt.Errorf("tlzrw1: %w", err)
			}
			if int64(out.Len()) != origLen {
				return nil, fmt.Errorf("tlzrw1: decoded %d bytes, want %d", out.Len(), origLen)
			}
		}
		return []decodedMember{{
			entry: format.Entry{
				Name:           singleOutName(origName, ext),
				Size:           int64(out.Len()),
				CompressedSize: cmprLen,
				Method:         "LH1",
			},
			data: out.Bytes(),
		}}, nil
	}

	// Variant 3: sequential multi-member .ARK archive.
	var members []decodedMember
	pos := int64(4)
	for pos+minMemberLen <= size {
		var fnLenBuf [1]byte
		if _, err := r.ReadAt(fnLenBuf[:], pos); err != nil {
			return nil, err
		}
		fnlen := int64(fnLenBuf[0])
		if fnlen < 1 || fnlen > 12 || pos+1+fnlen+10 > size {
			return nil, fmt.Errorf("tlzrw1: invalid v3 member header at %d", pos)
		}
		mhdr := make([]byte, fnlen+10)
		if _, err := r.ReadAt(mhdr, pos+1); err != nil {
			return nil, err
		}
		nameBytes := mhdr[:fnlen]
		if idx := bytes.IndexByte(nameBytes, 0); idx >= 0 {
			nameBytes = nameBytes[:idx]
		}
		name := string(nameBytes)
		if name == "" {
			name = fmt.Sprintf("member_%03d.bin", len(members))
		}
		// mhdr[fnlen : fnlen+2]: DOS attribs
		dosTime := binary.LittleEndian.Uint16(mhdr[fnlen+2 : fnlen+4])
		dosDate := binary.LittleEndian.Uint16(mhdr[fnlen+4 : fnlen+6])
		modTime := archtime.FromDOSParts(dosDate, dosTime)
		origLen := int64(binary.LittleEndian.Uint32(mhdr[fnlen+6 : fnlen+10]))
		if origLen > maxOrigSize {
			return nil, fmt.Errorf("tlzrw1: v3 member %q length %d exceeds limit", name, origLen)
		}
		if _, err := archiveutil.CheckOutputSize(origLen, 0); err != nil {
			return nil, fmt.Errorf("tlzrw1: %w", err)
		}
		dataPos := pos + 1 + fnlen + 10
		var out bytes.Buffer
		var consumed int64
		if origLen > 0 {
			src := io.NewSectionReader(r, dataPos, size-dataPos)
			consumed, err = lzhuf.DecodeLH1Counted(src, &out, origLen)
			if err != nil {
				return nil, fmt.Errorf("tlzrw1: %q: %w", name, err)
			}
			if int64(out.Len()) != origLen {
				return nil, fmt.Errorf("tlzrw1: %q: decoded %d bytes, want %d", name, out.Len(), origLen)
			}
		}
		members = append(members, decodedMember{
			entry: format.Entry{
				Name:           name,
				Size:           int64(out.Len()),
				CompressedSize: consumed,
				ModTime:        modTime,
				Method:         "LH1",
			},
			data: out.Bytes(),
		})
		nextPos := dataPos + consumed
		if nextPos <= pos {
			break
		}
		pos = nextPos
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("tlzrw1: no members decoded")
	}
	return members, nil
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, err := decodeAll(r, size, opts.OriginalName)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = m.entry
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, err := decodeAll(r, size, opts.OriginalName)
	if err != nil {
		return err
	}
	for _, m := range members {
		if err := sink.WriteEntry(m.entry, bytes.NewReader(m.data)); err != nil {
			return err
		}
	}
	return nil
}

var _ time.Time // ensure time import used if needed
