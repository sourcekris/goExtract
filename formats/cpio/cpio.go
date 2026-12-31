package cpio

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	cpioTrailer    = "TRAILER!!!"
	cpioMaxMembers = 200000
	cpioMaxNameLen = 4096

	modeTypeMask = 0170000
	modeReg      = 0100000
	modeDir      = 0040000
)

func init() {
	format.Register(&Format{})
}

// Format implements native CPIO archive extraction supporting SVR4 ASCII newc
// ("070701"), SVR4 CRC ("070702"), POSIX.1 portable ASCII odc ("070707"), and
// old binary CPIO (0x71c7 LE / 0xc771 BE).
type Format struct{}

func (f *Format) ID() string           { return "cpio" }
func (f *Format) Name() string         { return "CPIO Archive" }
func (f *Format) Extensions() []string { return []string{"cpio"} }
func (f *Format) Headerless() bool     { return false }

// Member describes a parsed CPIO archive entry.
type Member struct {
	Name    string
	Size    int64
	Mode    uint32
	ModTime time.Time
	DataOff int64
	IsDir   bool
}

func alignUp(v, align int64) int64 {
	if align <= 1 {
		return v
	}
	rem := v % align
	if rem == 0 {
		return v
	}
	return v + (align - rem)
}

func parseHex32(b []byte) (uint64, error) {
	return strconv.ParseUint(string(b), 16, 64)
}

func parseOct(b []byte) (uint64, error) {
	return strconv.ParseUint(string(b), 8, 64)
}

func parseArchive(r io.ReaderAt, size int64) ([]Member, string, error) {
	members, _, variant, err := ParseStream(r, size)
	return members, variant, err
}

// ParseStream parses a single CPIO stream starting at offset 0 of r and returns
// its entries, the byte offset immediately following the TRAILER!!! record,
// and the detected CPIO variant.
func ParseStream(r io.ReaderAt, size int64) ([]Member, int64, string, error) {
	if size < 26 {
		return nil, 0, "", fmt.Errorf("cpio: archive too small (%d bytes)", size)
	}
	var lead [6]byte
	if _, err := r.ReadAt(lead[:], 0); err != nil {
		return nil, 0, "", err
	}

	var members []Member
	var variant string
	var off int64

	switch {
	case bytes.Equal(lead[:], []byte("070701")) || bytes.Equal(lead[:], []byte("070702")):
		if lead[5] == '1' {
			variant = "SVR4 newc"
		} else {
			variant = "SVR4 crc"
		}
		var hdr [110]byte
		for off < size && len(members) < cpioMaxMembers {
			if off+110 > size {
				return nil, 0, "", fmt.Errorf("cpio: truncated newc header at offset %d", off)
			}
			if _, err := r.ReadAt(hdr[:], off); err != nil {
				return nil, 0, "", err
			}
			if !bytes.Equal(hdr[0:6], []byte("070701")) && !bytes.Equal(hdr[0:6], []byte("070702")) {
				return nil, 0, "", fmt.Errorf("cpio: invalid newc magic at offset %d", off)
			}
			mode, err := parseHex32(hdr[14:22])
			if err != nil {
				return nil, 0, "", fmt.Errorf("cpio: invalid mode at offset %d", off)
			}
			mtime, err := parseHex32(hdr[46:54])
			if err != nil {
				return nil, 0, "", fmt.Errorf("cpio: invalid mtime at offset %d", off)
			}
			fsize, err := parseHex32(hdr[54:62])
			if err != nil {
				return nil, 0, "", fmt.Errorf("cpio: invalid filesize at offset %d", off)
			}
			namesize, err := parseHex32(hdr[94:102])
			if err != nil || namesize == 0 || namesize > cpioMaxNameLen {
				return nil, 0, "", fmt.Errorf("cpio: invalid namesize at offset %d", off)
			}
			nameOff := off + 110
			if nameOff+int64(namesize) > size {
				return nil, 0, "", fmt.Errorf("cpio: truncated filename at offset %d", off)
			}
			nbuf := make([]byte, namesize)
			if _, err := r.ReadAt(nbuf, nameOff); err != nil {
				return nil, 0, "", err
			}
			name := strings.TrimRight(string(nbuf), "\x00")
			dataOff := alignUp(nameOff+int64(namesize), 4)
			if dataOff+int64(fsize) > size {
				return nil, 0, "", fmt.Errorf("cpio: entry %q exceeds archive bounds", name)
			}
			nextOff := alignUp(dataOff+int64(fsize), 4)
			if name == cpioTrailer {
				return members, nextOff, variant, nil
			}
			if m, ok := buildMember(name, int64(fsize), uint32(mode), int64(mtime), dataOff); ok {
				members = append(members, m)
			}
			off = nextOff
		}
		return nil, 0, "", fmt.Errorf("cpio: missing %s sentinel", cpioTrailer)

	case bytes.Equal(lead[:], []byte("070707")):
		variant = "POSIX odc"
		var hdr [76]byte
		for off < size && len(members) < cpioMaxMembers {
			if off+76 > size {
				return nil, 0, "", fmt.Errorf("cpio: truncated odc header at offset %d", off)
			}
			if _, err := r.ReadAt(hdr[:], off); err != nil {
				return nil, 0, "", err
			}
			if !bytes.Equal(hdr[0:6], []byte("070707")) {
				return nil, 0, "", fmt.Errorf("cpio: invalid odc magic at offset %d", off)
			}
			mode, err := parseOct(hdr[18:24])
			if err != nil {
				return nil, 0, "", fmt.Errorf("cpio: invalid odc mode at offset %d", off)
			}
			mtime, err := parseOct(hdr[48:59])
			if err != nil {
				return nil, 0, "", fmt.Errorf("cpio: invalid odc mtime at offset %d", off)
			}
			namesize, err := parseOct(hdr[59:65])
			if err != nil || namesize == 0 || namesize > cpioMaxNameLen {
				return nil, 0, "", fmt.Errorf("cpio: invalid odc namesize at offset %d", off)
			}
			fsize, err := parseOct(hdr[65:76])
			if err != nil {
				return nil, 0, "", fmt.Errorf("cpio: invalid odc filesize at offset %d", off)
			}
			nameOff := off + 76
			if nameOff+int64(namesize) > size {
				return nil, 0, "", fmt.Errorf("cpio: truncated odc filename at offset %d", off)
			}
			nbuf := make([]byte, namesize)
			if _, err := r.ReadAt(nbuf, nameOff); err != nil {
				return nil, 0, "", err
			}
			name := strings.TrimRight(string(nbuf), "\x00")
			dataOff := nameOff + int64(namesize)
			if dataOff+int64(fsize) > size {
				return nil, 0, "", fmt.Errorf("cpio: entry %q exceeds archive bounds", name)
			}
			nextOff := dataOff + int64(fsize)
			if name == cpioTrailer {
				return members, nextOff, variant, nil
			}
			if m, ok := buildMember(name, int64(fsize), uint32(mode), int64(mtime), dataOff); ok {
				members = append(members, m)
			}
			off = nextOff
		}
		return nil, 0, "", fmt.Errorf("cpio: missing %s sentinel", cpioTrailer)

	case (lead[0] == 0xc7 && lead[1] == 0x71) || (lead[0] == 0x71 && lead[1] == 0xc7):
		var bo binary.ByteOrder = binary.LittleEndian
		variant = "Binary LE"
		if lead[0] == 0x71 && lead[1] == 0xc7 {
			bo = binary.BigEndian
			variant = "Binary BE"
		}
		var hdr [26]byte
		for off < size && len(members) < cpioMaxMembers {
			if off+26 > size {
				return nil, 0, "", fmt.Errorf("cpio: truncated binary header at offset %d", off)
			}
			if _, err := r.ReadAt(hdr[:], off); err != nil {
				return nil, 0, "", err
			}
			if bo.Uint16(hdr[0:2]) != 0o070707 {
				return nil, 0, "", fmt.Errorf("cpio: invalid binary magic at offset %d", off)
			}
			mode := uint32(bo.Uint16(hdr[6:8]))
			mtime := int64(uint32(bo.Uint16(hdr[16:18]))<<16 | uint32(bo.Uint16(hdr[18:20])))
			namesize := int64(bo.Uint16(hdr[20:22]))
			fsize := int64(uint32(bo.Uint16(hdr[22:24]))<<16 | uint32(bo.Uint16(hdr[24:26])))
			if namesize <= 0 || namesize > cpioMaxNameLen {
				return nil, 0, "", fmt.Errorf("cpio: invalid binary namesize at offset %d", off)
			}
			nameOff := off + 26
			if nameOff+namesize > size {
				return nil, 0, "", fmt.Errorf("cpio: truncated binary filename at offset %d", off)
			}
			nbuf := make([]byte, namesize)
			if _, err := r.ReadAt(nbuf, nameOff); err != nil {
				return nil, 0, "", err
			}
			name := strings.TrimRight(string(nbuf), "\x00")
			dataOff := alignUp(nameOff+namesize, 2)
			if dataOff+fsize > size {
				return nil, 0, "", fmt.Errorf("cpio: entry %q exceeds archive bounds", name)
			}
			nextOff := alignUp(dataOff+fsize, 2)
			if name == cpioTrailer {
				return members, nextOff, variant, nil
			}
			if m, ok := buildMember(name, fsize, mode, mtime, dataOff); ok {
				members = append(members, m)
			}
			off = nextOff
		}
		return nil, 0, "", fmt.Errorf("cpio: missing %s sentinel", cpioTrailer)

	default:
		return nil, 0, "", fmt.Errorf("cpio: unrecognized magic")
	}
}

func buildMember(name string, fsize int64, mode uint32, mtime int64, dataOff int64) (Member, bool) {
	name = strings.TrimPrefix(name, "./")
	name = strings.TrimRight(name, "/")
	if name == "" || name == "." {
		return Member{}, false
	}
	var modTime time.Time
	if mtime > 0 {
		modTime = time.Unix(mtime, 0).UTC()
	}
	ftype := mode & modeTypeMask
	switch ftype {
	case modeDir:
		return Member{Name: name, Mode: mode, ModTime: modTime, IsDir: true}, true
	case modeReg, 0:
		return Member{Name: name, Size: fsize, Mode: mode, ModTime: modTime, DataOff: dataOff}, true
	default:
		// Safely skip symlinks, FIFOs, sockets, and device nodes.
		return Member{}, false
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	_, variant, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		method := "Store"
		if m.IsDir {
			method = "Dir"
		}
		out[i] = format.Entry{
			Name:           m.Name,
			Size:           m.Size,
			CompressedSize: m.Size,
			ModTime:        m.ModTime,
			IsDir:          m.IsDir,
			Method:         method,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.IsDir {
			entry := format.Entry{
				Name:    m.Name,
				ModTime: m.ModTime,
				IsDir:   true,
				Method:  "Dir",
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		entry := format.Entry{
			Name:           m.Name,
			Size:           m.Size,
			CompressedSize: m.Size,
			ModTime:        m.ModTime,
			Method:         "Store",
		}
		sr := io.NewSectionReader(r, m.DataOff, m.Size)
		if err := sink.WriteEntry(entry, sr); err != nil {
			return err
		}
	}
	return nil
}
