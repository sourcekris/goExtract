package xie

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	xieHeaderSize = 25

	xieMethodLH5   = 0x01
	xieMethodStore = 0x02
)

var xieMagic = [2]byte{'M', 'S'}

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Mercury Soft's MSXiE v1.40 (.xie)
// archives, which concatenate 25-byte member headers ("MS", version 0x0E,
// method 1 = Okumura AR002 -lh5- with 4-byte size prefix, method 2 = Store).
type Format struct{}

func (f *Format) ID() string           { return "xie" }
func (f *Format) Name() string         { return "Mercury Soft MSXiE Archive (XIE)" }
func (f *Format) Extensions() []string { return []string{"xie"} }
func (f *Format) Headerless() bool     { return false }

type xieMember struct {
	version  byte
	method   byte
	origSize uint32
	compSize uint32
	name     string
	dataOff  int64
}

func (m xieMember) methodName() string {
	switch m.method {
	case xieMethodLH5:
		return "LH5"
	case xieMethodStore:
		return "Store"
	default:
		return fmt.Sprintf("XIE-M%d", m.method)
	}
}

func parseXIE(r io.ReaderAt, size int64) ([]xieMember, error) {
	if size < xieHeaderSize {
		return nil, fmt.Errorf("xie: archive too small (%d bytes)", size)
	}

	var members []xieMember
	off := int64(0)
	for off < size {
		if off+xieHeaderSize > size {
			return nil, fmt.Errorf("xie: truncated member header at offset %d", off)
		}
		var hdr [xieHeaderSize]byte
		if _, err := r.ReadAt(hdr[:], off); err != nil {
			return nil, err
		}
		if hdr[0] != xieMagic[0] || hdr[1] != xieMagic[1] {
			return nil, fmt.Errorf("xie: invalid member magic at offset %d", off)
		}
		ver := hdr[2]
		meth := hdr[3]
		if ver == 0 || ver > 0x20 || (meth != xieMethodLH5 && meth != xieMethodStore) {
			return nil, fmt.Errorf("xie: unsupported version 0x%02X / method 0x%02X", ver, meth)
		}

		origSize := binary.LittleEndian.Uint32(hdr[4:8])
		compSize := binary.LittleEndian.Uint32(hdr[8:12])
		nameLen := int(hdr[12])
		if nameLen == 0 || nameLen > 12 {
			return nil, fmt.Errorf("xie: invalid filename length %d at offset %d", nameLen, off)
		}
		for i := 0; i < nameLen; i++ {
			c := hdr[13+i]
			if c < 0x20 || c > 0x7E {
				return nil, fmt.Errorf("xie: invalid filename character 0x%02X", c)
			}
		}
		name := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(string(hdr[13:13+nameLen])), "\\", "/"), "/")
		if name == "" {
			return nil, fmt.Errorf("xie: empty member filename")
		}

		if meth == xieMethodStore && compSize != origSize {
			return nil, fmt.Errorf("xie: stored member %q size mismatch (%d != %d)", name, compSize, origSize)
		}
		if meth == xieMethodLH5 && compSize < 4 {
			return nil, fmt.Errorf("xie: compressed member %q too short (%d bytes)", name, compSize)
		}

		dataOff := off + xieHeaderSize
		nextOff := dataOff + int64(compSize)
		if nextOff > size {
			return nil, fmt.Errorf("xie: member %q data exceeds archive bounds (%d > %d)", name, nextOff, size)
		}

		if meth == xieMethodLH5 {
			var inner [4]byte
			if _, err := r.ReadAt(inner[:], dataOff); err != nil {
				return nil, err
			}
			if binary.LittleEndian.Uint32(inner[:]) != origSize {
				return nil, fmt.Errorf("xie: compressed member %q inner size mismatch", name)
			}
		}

		members = append(members, xieMember{
			version:  ver,
			method:   meth,
			origSize: origSize,
			compSize: compSize,
			name:     name,
			dataOff:  dataOff,
		})
		off = nextOff
	}

	if len(members) == 0 {
		return nil, fmt.Errorf("xie: archive contains no members")
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < xieHeaderSize {
		return format.ProbeResult{}
	}
	var head [4]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if head[0] != xieMagic[0] || head[1] != xieMagic[1] {
		return format.ProbeResult{}
	}
	members, err := parseXIE(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("MSXiE v%d.%d", members[0].version/10, members[0].version%10),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseXIE(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(members))
	for _, m := range members {
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			Method:         m.methodName(),
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, err := parseXIE(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		initCap, err := archiveutil.CheckOutputSize(int64(m.origSize), 0)
		if err != nil {
			return fmt.Errorf("xie: %s: %w", m.name, err)
		}
		var data []byte
		switch m.method {
		case xieMethodStore:
			data, err = archiveutil.AllocOutput(int64(m.origSize))
			if err != nil {
				return fmt.Errorf("xie: %s: %w", m.name, err)
			}
			if m.origSize > 0 {
				if _, err := r.ReadAt(data, m.dataOff); err != nil {
					return fmt.Errorf("xie: read %s: %w", m.name, err)
				}
			}
		case xieMethodLH5:
			var buf bytes.Buffer
			if m.origSize > 0 {
				buf.Grow(initCap)
				sr := io.NewSectionReader(r, m.dataOff+4, int64(m.compSize-4))
				if err := lzhuf.DecodeLH5x(sr, &buf, int64(m.origSize), lzhuf.VariantLH5, 0x00, false); err != nil {
					return fmt.Errorf("xie: decode %s: %w", m.name, err)
				}
			}
			data = buf.Bytes()
		default:
			return fmt.Errorf("xie: unsupported method 0x%02X for %s", m.method, m.name)
		}

		if uint32(len(data)) != m.origSize {
			return fmt.Errorf("xie: %s decoded length %d != expected %d", m.name, len(data), m.origSize)
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			Method:         m.methodName(),
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
