package ace

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"path"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

var aceMagic = []byte("**ACE**")

const (
	hdrTypeMain        = 0
	hdrTypeFile32      = 1
	hdrTypeRecovery32  = 2
	hdrTypeFile64      = 3
	hdrTypeRecovery64A = 4
	hdrTypeRecovery64B = 5

	flagAddSize     = 1 << 0
	flagComment     = 1 << 1
	flag64Bit       = 1 << 2
	flagV20Format   = 1 << 8
	flagSFX         = 1 << 9
	flagNTSecurity  = 1 << 10
	flagMultiVolume = 1 << 11
	flagContPrev    = 1 << 12
	flagContNext    = 1 << 13
	flagPassword    = 1 << 14
	flagSolid       = 1 << 15

	attrDirectory = 0x10

	compStored  = 0
	compLZ77    = 1
	compBlocked = 2

	maxSFXScan  = 512 * 1024
	maxMembers  = 65535
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for WinACE / ACE v1.0 & v2.0 (.ace)
// archives (including SFX stubs, solid archives, Store, LZ77 v1, and ACE 2.0
// Blocked mode with LZ77, DELTA, EXE, SOUND, and PIC filters).
type Format struct{}

func (f *Format) ID() string           { return "ace" }
func (f *Format) Name() string         { return "ACE Archive" }
func (f *Format) Extensions() []string { return []string{"ace"} }
func (f *Format) Headerless() bool     { return false }

func aceCRC32(data []byte) uint32 {
	return ^crc32.ChecksumIEEE(data)
}

func aceCRC16(data []byte) uint16 {
	return uint16(aceCRC32(data))
}

func compName(t byte) string {
	switch t {
	case compStored:
		return "Store"
	case compLZ77:
		return "ACE 1.0 LZ77"
	case compBlocked:
		return "ACE 2.0 Blocked"
	default:
		return fmt.Sprintf("Method %d", t)
	}
}

// sanitizeAceName strips null terminators, drive letters, and path-traversal
// components (defending against CVE-2018-20250 style crafted ACE filenames).
func sanitizeAceName(raw []byte) string {
	if nul := bytes.IndexByte(raw, 0); nul >= 0 {
		raw = raw[:nul]
	}
	s := strings.ReplaceAll(string(raw), "\\", "/")
	var parts []string
	for _, seg := range strings.Split(s, "/") {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if len(seg) >= 2 && seg[1] == ':' {
			seg = seg[2:]
			if seg == "" {
				continue
			}
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return "unnamed"
	}
	return path.Join(parts...)
}

type aceFile struct {
	name       string
	isDir      bool
	encrypted  bool
	multiVol   bool
	modTime    time.Time
	compType   byte
	dicSize    int
	origSize   int64
	packSize   int64
	dataOffset int64
	crc32      uint32
}

type parsedAce struct {
	isV20    bool
	isSolid  bool
	isSFX    bool
	files    []aceFile
}

func readRawHeader(r io.ReaderAt, size, pos int64) (hType byte, hFlags uint16, body []byte, nextPos int64, err error) {
	if pos+4 > size {
		return 0, 0, nil, 0, io.EOF
	}
	var prefix [4]byte
	if _, err := r.ReadAt(prefix[:], pos); err != nil {
		return 0, 0, nil, 0, err
	}
	wantCRC := binary.LittleEndian.Uint16(prefix[0:2])
	hdrSize := int64(binary.LittleEndian.Uint16(prefix[2:4]))
	if hdrSize < 3 || pos+4+hdrSize > size {
		return 0, 0, nil, 0, errors.New("ace: truncated header")
	}
	body = make([]byte, int(hdrSize))
	if _, err := r.ReadAt(body, pos+4); err != nil {
		return 0, 0, nil, 0, err
	}
	if got := aceCRC16(body); got != wantCRC {
		return 0, 0, nil, 0, fmt.Errorf("ace: header CRC-16 mismatch at offset %d (expected %04X, got %04X)", pos, wantCRC, got)
	}
	hType = body[0]
	hFlags = binary.LittleEndian.Uint16(body[1:3])
	return hType, hFlags, body, pos + 4 + hdrSize, nil
}

func findMainHeader(r io.ReaderAt, size int64) (mainPos int64, isSFX bool, err error) {
	if size < 31 {
		return 0, false, errors.New("ace: file too small")
	}
	var head [32]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return 0, false, err
	}
	if bytes.Equal(head[7:14], aceMagic) {
		ht, hf, body, _, err := readRawHeader(r, size, 0)
		if err == nil && ht == hdrTypeMain && hf&flagAddSize == 0 && len(body) >= 26 && bytes.Equal(body[3:10], aceMagic) {
			return 0, false, nil
		}
	}

	// Only scan for embedded ACE SFX header on MZ executables.
	if head[0] != 'M' || head[1] != 'Z' {
		return 0, false, errors.New("ace: magic not found")
	}
	scanLen := size
	if scanLen > maxSFXScan {
		scanLen = maxSFXScan
	}
	buf := make([]byte, int(scanLen))
	if _, err := r.ReadAt(buf, 0); err != nil {
		return 0, false, err
	}
	searchFrom := 7
	for searchFrom < len(buf) {
		idx := bytes.Index(buf[searchFrom:], aceMagic)
		if idx < 0 {
			break
		}
		cand := int64(searchFrom + idx - 7)
		ht, hf, body, _, err := readRawHeader(r, size, cand)
		if err == nil && ht == hdrTypeMain && hf&flagAddSize == 0 && len(body) >= 26 && bytes.Equal(body[3:10], aceMagic) {
			return cand, true, nil
		}
		searchFrom += idx + 1
	}
	return 0, false, errors.New("ace: main header not found")
}

func parseArchive(r io.ReaderAt, size int64) (*parsedAce, error) {
	mainPos, isSFX, err := findMainHeader(r, size)
	if err != nil {
		return nil, err
	}

	ht, mainFlags, body, pos, err := readRawHeader(r, size, mainPos)
	if err != nil {
		return nil, err
	}
	if ht != hdrTypeMain || len(body) < 26 || !bytes.Equal(body[3:10], aceMagic) {
		return nil, errors.New("ace: invalid main header")
	}

	res := &parsedAce{
		isV20:   (mainFlags & flagV20Format) != 0,
		isSolid: (mainFlags & flagSolid) != 0,
		isSFX:   isSFX || (mainFlags&flagSFX) != 0,
	}

	for pos < size && len(res.files) < maxMembers {
		ht, hf, body, dataPos, err := readRawHeader(r, size, pos)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}

		switch ht {
		case hdrTypeFile32, hdrTypeFile64:
			if hf&flagAddSize == 0 {
				return nil, errors.New("ace: file header missing ADDSIZE flag")
			}
			i := 3
			var packSize, origSize uint64
			if hf&flag64Bit != 0 {
				if ht != hdrTypeFile64 || i+16 > len(body) {
					return nil, errors.New("ace: malformed 64-bit file header")
				}
				packSize = binary.LittleEndian.Uint64(body[i : i+8])
				origSize = binary.LittleEndian.Uint64(body[i+8 : i+16])
				i += 16
			} else {
				if ht != hdrTypeFile32 || i+8 > len(body) {
					return nil, errors.New("ace: malformed 32-bit file header")
				}
				packSize = uint64(binary.LittleEndian.Uint32(body[i : i+4]))
				origSize = uint64(binary.LittleEndian.Uint32(body[i+4 : i+8]))
				i += 8
			}
			if i+20 > len(body) {
				return nil, errors.New("ace: truncated file metadata")
			}
			dosDT := binary.LittleEndian.Uint32(body[i : i+4])
			attribs := binary.LittleEndian.Uint32(body[i+4 : i+8])
			fileCRC := binary.LittleEndian.Uint32(body[i+8 : i+12])
			cType := body[i+12]
			// body[i+13] is compqual
			params := binary.LittleEndian.Uint16(body[i+14 : i+16])
			// body[i+16:i+18] is reserved1
			fnLen := int(binary.LittleEndian.Uint16(body[i+18 : i+20]))
			i += 20
			if i+fnLen > len(body) {
				return nil, errors.New("ace: truncated filename in header")
			}
			name := sanitizeAceName(body[i : i+fnLen])

			if packSize > uint64(size-dataPos) {
				return nil, fmt.Errorf("ace: entry %q packed data out of bounds", name)
			}
			if _, err := archiveutil.CheckOutputSize(int64(origSize), 0); err != nil {
				return nil, fmt.Errorf("ace: %w", err)
			}

			dicBits := int(params&0x0F) + 10
			if dicBits > lzMaxDicBits {
				dicBits = lzMaxDicBits
			}
			res.files = append(res.files, aceFile{
				name:       name,
				isDir:      (attribs & attrDirectory) != 0,
				encrypted:  (hf & flagPassword) != 0,
				multiVol:   (hf & (flagContPrev | flagContNext)) != 0,
				modTime:    archtime.FromDOS(dosDT),
				compType:   cType,
				dicSize:    1 << uint(dicBits),
				origSize:   int64(origSize),
				packSize:   int64(packSize),
				dataOffset: dataPos,
				crc32:      fileCRC,
			})
			pos = dataPos + int64(packSize)

		case hdrTypeRecovery32, hdrTypeRecovery64A, hdrTypeRecovery64B:
			var addSize uint64
			if hf&flag64Bit != 0 {
				if len(body) < 11 {
					return nil, errors.New("ace: truncated 64-bit recovery header")
				}
				addSize = binary.LittleEndian.Uint64(body[3:11])
			} else {
				if len(body) < 7 {
					return nil, errors.New("ace: truncated 32-bit recovery header")
				}
				addSize = uint64(binary.LittleEndian.Uint32(body[3:7]))
			}
			if addSize > uint64(size-dataPos) {
				return nil, errors.New("ace: recovery record out of bounds")
			}
			pos = dataPos + int64(addSize)

		default:
			var addSize uint64
			if hf&flagAddSize != 0 {
				if hf&flag64Bit != 0 && len(body) >= 11 {
					addSize = binary.LittleEndian.Uint64(body[3:11])
				} else if len(body) >= 7 {
					addSize = uint64(binary.LittleEndian.Uint32(body[3:7]))
				}
			}
			if addSize > uint64(size-dataPos) {
				return nil, errors.New("ace: unknown header addsize out of bounds")
			}
			pos = dataPos + int64(addSize)
		}
	}

	return res, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	p, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	v := "ACE 1.0"
	if p.isV20 {
		v = "ACE 2.0"
	}
	if p.isSolid {
		v += " (solid)"
	}
	if p.isSFX {
		v += " SFX"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    v,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	p, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(p.files))
	for i, af := range p.files {
		out[i] = format.Entry{
			Name:           af.name,
			Size:           af.origSize,
			CompressedSize: af.packSize,
			ModTime:        af.modTime,
			IsDir:          af.isDir,
			Method:         compName(af.compType),
			CRC:            af.crc32,
			HasCRC:         !af.isDir,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	p, err := parseArchive(r, size)
	if err != nil {
		return err
	}

	eng := newAceEngine()
	for _, af := range p.files {
		if af.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    af.name,
				IsDir:   true,
				ModTime: af.modTime,
			}, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		if af.encrypted {
			return fmt.Errorf("ace: entry %q is encrypted (not supported)", af.name)
		}
		if af.multiVol {
			return fmt.Errorf("ace: entry %q spans multiple volumes (not supported)", af.name)
		}

		// Reset dictionary between members on non-solid archives.
		if !p.isSolid {
			eng = newAceEngine()
		}

		raw, err := archiveutil.ReadSlice(r, size, af.dataOffset, af.packSize)
		if err != nil {
			return fmt.Errorf("ace: entry %q: %w", af.name, err)
		}

		var data []byte
		switch af.compType {
		case compStored:
			data, err = eng.decompressStored(raw, af.origSize, af.dicSize)
		case compLZ77:
			data, err = eng.decompressLZ77(raw, af.origSize, af.dicSize)
		case compBlocked:
			data, err = eng.decompressBlocked(raw, af.origSize, af.dicSize)
		default:
			return fmt.Errorf("ace: entry %q uses unsupported compression type %d", af.name, af.compType)
		}
		if err != nil {
			return fmt.Errorf("ace: decompress %q: %w", af.name, err)
		}

		if gotCRC := aceCRC32(data); gotCRC != af.crc32 {
			return fmt.Errorf("ace: entry %q CRC-32 mismatch (expected %08X, got %08X)", af.name, af.crc32, gotCRC)
		}

		entry := format.Entry{
			Name:           af.name,
			Size:           af.origSize,
			CompressedSize: af.packSize,
			ModTime:        af.modTime,
			Method:         compName(af.compType),
			CRC:            af.crc32,
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
