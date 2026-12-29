package uha

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	uhaHdrLenV6     = 39
	uhaOrderStore   = 0
	uhaOrderRLE     = 1
	uhaOrderLZ78Min = 2
	uhaOrderLZ78Max = 7
	uhaOrderLZPMin  = 8
	uhaOrderLZPMax  = 23
	uhaOrderPPMMin  = 24
	uhaOrderPPMMax  = 39
	uhaOrderALZMin  = 40
	uhaOrderALZMax  = 87

	uhaMaxMembers = 200000
	uhaMaxDecoded = 256 * 1024 * 1024
)

var uhaInitSBox = [256]byte{
	0xc3, 0xae, 0x65, 0x6b, 0x78, 0x47, 0xf2, 0x91, 0xd6, 0x50, 0xcb, 0x65, 0x20, 0xbd, 0x75, 0xbf,
	0x45, 0xa1, 0xcd, 0x6b, 0xb4, 0x5f, 0x25, 0xb6, 0x39, 0xbf, 0xff, 0x37, 0xae, 0x45, 0x37, 0xed,
	0xa5, 0xfa, 0x5c, 0xf3, 0x1b, 0x20, 0xae, 0x0b, 0xf3, 0xe6, 0xc6, 0x8d, 0x1b, 0x3b, 0x1e, 0x41,
	0x65, 0x18, 0x9a, 0xe1, 0xad, 0xc2, 0x24, 0x2f, 0xa0, 0xd4, 0x7a, 0x2c, 0x52, 0x2c, 0xd6, 0xf4,
	0x55, 0xa7, 0x84, 0x6c, 0x8d, 0x6b, 0x4d, 0x85, 0x32, 0x12, 0xdc, 0x0a, 0x8c, 0xdc, 0x2a, 0xe7,
	0xcd, 0xbd, 0xf9, 0x79, 0x61, 0x65, 0x08, 0x87, 0x5e, 0xdc, 0x28, 0x48, 0x97, 0x35, 0xbf, 0xb2,
	0xd6, 0xa1, 0x4b, 0x68, 0x20, 0x4c, 0xf5, 0xb2, 0x7b, 0x5f, 0xf7, 0x9a, 0x8a, 0xa1, 0x1f, 0x47,
	0x84, 0xd5, 0x64, 0x22, 0x13, 0x2f, 0xac, 0xf8, 0x25, 0x0f, 0x09, 0xc3, 0x9b, 0xd5, 0xfb, 0x3b,
	0xd5, 0x40, 0xdf, 0x1e, 0x3d, 0x9d, 0x07, 0xd2, 0xe9, 0x23, 0xcc, 0xd5, 0x21, 0xf9, 0x72, 0x1b,
	0x94, 0x34, 0x26, 0xa3, 0x66, 0xcc, 0x8a, 0x7b, 0xe6, 0xea, 0x15, 0xa4, 0x3e, 0x26, 0xdc, 0x4d,
	0xe0, 0xdd, 0x06, 0x85, 0x5e, 0x13, 0xf0, 0x68, 0x7b, 0x27, 0x59, 0x10, 0xd7, 0xff, 0xa8, 0xee,
	0x0b, 0xb1, 0xcc, 0x2f, 0xc2, 0x58, 0x5b, 0xd5, 0xa3, 0x54, 0x6e, 0x27, 0x55, 0xb9, 0xd0, 0xfd,
	0x3d, 0xc5, 0xd1, 0xb6, 0xcc, 0x3b, 0x39, 0x6b, 0x75, 0x42, 0x9f, 0xf1, 0xe2, 0xb8, 0x57, 0x2b,
	0xf7, 0x3f, 0xe7, 0x72, 0x49, 0xe5, 0x15, 0x8a, 0x3c, 0x33, 0x79, 0x2a, 0xd4, 0xee, 0xa1, 0xe6,
	0xc1, 0xf5, 0x16, 0x69, 0x09, 0x2f, 0xa8, 0xa7, 0x0c, 0x3c, 0x62, 0x62, 0xfe, 0xc4, 0xce, 0xba,
	0xb9, 0xfd, 0xb9, 0xaf, 0x61, 0x31, 0x70, 0x46, 0x0d, 0xfa, 0x44, 0x08, 0xb3, 0x34, 0xb2, 0xe5,
}

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Uwe Herklotz's UHARC 0.6b (.uha)
// solid archives, supporting Store, RLE, LZ78, LZP, ALZ (fast/normal/best),
// PPM, and x86/multimedia post-filters with header and per-file CRC-32 checks.
type Format struct{}

func (f *Format) ID() string           { return "uha" }
func (f *Format) Name() string         { return "UHARC Archive" }
func (f *Format) Extensions() []string { return []string{"uha"} }
func (f *Format) Headerless() bool     { return false }

type uhaHeader struct {
	version       byte
	flags         byte
	family        byte
	order         byte
	ndirs         uint16
	usize         uint32
	psize         uint32
	fileCount     uint32
	namesUnpacked uint32
	namesPacked   uint32
	attrsPacked   uint32
	w33           uint16
	w35           uint16
	check16       uint16

	dataOff  int64
	crcOff   int64
	namesOff int64
	attrsOff int64
}

type uhaMember struct {
	name    string
	size    uint32
	crc     uint32
	modTime time.Time
	dosAttr byte
}

func uhaDescramble(buf []byte) {
	s := uhaInitSBox
	i := 0
	j := 0xFE
	for k := range buf {
		j = (j + 1) & 0xFF
		i = (i + 1) & 0xFF
		b := s[i]
		t := s[(i-1)&0xFF] + b
		s[i] = t
		buf[k] ^= t
		s[j] -= b
	}
}

func uhaCRC32Member(data []byte) uint32 {
	return crc32.ChecksumIEEE(data)
}

func le24(p []byte) uint32 {
	return uint32(p[0]) | (uint32(p[1]) << 8) | (uint32(p[2]) << 16)
}

func uhaCodecName(order byte) string {
	switch {
	case order == uhaOrderStore:
		return "Store"
	case order == uhaOrderRLE:
		return "RLE"
	case order >= uhaOrderLZ78Min && order <= uhaOrderLZ78Max:
		return "LZ78"
	case order >= uhaOrderLZPMin && order <= uhaOrderLZPMax:
		return "LZP"
	case order >= uhaOrderPPMMin && order <= uhaOrderPPMMax:
		return "PPM"
	case order >= uhaOrderALZMin && order <= uhaOrderALZMax:
		return "ALZ"
	default:
		return fmt.Sprintf("UHA-%d", order)
	}
}

func parseUHAHeader(r io.ReaderAt, size int64) (*uhaHeader, error) {
	if size < uhaHdrLenV6 {
		return nil, errors.New("uha: archive too small")
	}
	var raw [uhaHdrLenV6]byte
	if _, err := r.ReadAt(raw[:], 0); err != nil {
		return nil, err
	}
	if raw[0] != 'U' || raw[1] != 'H' || raw[2] != 'A' {
		return nil, errors.New("uha: invalid signature")
	}
	if raw[3] != 6 {
		return nil, fmt.Errorf("uha: unsupported UHARC version 0.%d (only 0.6b is supported)", raw[3])
	}

	var dec [uhaHdrLenV6]byte
	copy(dec[:], raw[:])
	seed := raw[37]
	for i := 0; i < 31; i++ {
		dec[4+i] = raw[4+i] ^ byte(uint32(seed)+uint32(i*i))
	}
	check16 := binary.LittleEndian.Uint16(raw[37:39])
	if check16 != uint16(crc32.ChecksumIEEE(dec[4:35])&0xFFFF) {
		return nil, errors.New("uha: header checksum mismatch")
	}

	h := &uhaHeader{
		version:       raw[3],
		flags:         dec[8],
		family:        dec[9],
		order:         dec[10],
		ndirs:         binary.LittleEndian.Uint16(dec[11:13]),
		usize:         binary.LittleEndian.Uint32(dec[13:17]),
		psize:         binary.LittleEndian.Uint32(dec[17:21]),
		fileCount:     le24(dec[21:24]),
		namesUnpacked: le24(dec[24:27]),
		namesPacked:   le24(dec[27:30]),
		attrsPacked:   le24(dec[30:33]),
		w33:           binary.LittleEndian.Uint16(dec[33:35]),
		w35:           binary.LittleEndian.Uint16(dec[35:37]),
		check16:       check16,
	}

	h.dataOff = uhaHdrLenV6
	h.crcOff = h.dataOff + int64(h.psize)
	h.namesOff = h.crcOff + int64(h.fileCount)*4
	h.attrsOff = h.namesOff + int64(h.namesPacked)
	endOff := h.attrsOff + int64(h.attrsPacked)
	if endOff > size {
		return nil, errors.New("uha: archive truncated")
	}
	return h, nil
}

func readUHAMembers(r io.ReaderAt, h *uhaHeader) ([]uhaMember, error) {
	if (h.flags & 0x06) != 0 {
		return nil, errors.New("uha: encrypted archives are not supported")
	}
	if h.fileCount == 0 {
		return nil, nil
	}
	if h.fileCount > uhaMaxMembers {
		return nil, errors.New("uha: too many archive members")
	}
	if h.namesPacked == 0 || h.attrsPacked == 0 || h.namesUnpacked == 0 || h.ndirs == 0 {
		return nil, errors.New("uha: invalid metadata block sizes")
	}
	if uint64(h.ndirs)+uint64(h.fileCount) > uint64(h.namesUnpacked) {
		return nil, errors.New("uha: invalid names table length")
	}

	namesRaw := make([]byte, h.namesPacked)
	if _, err := r.ReadAt(namesRaw, h.namesOff); err != nil {
		return nil, err
	}
	uhaDescramble(namesRaw)
	names := make([]byte, h.namesUnpacked)
	if err := uhaLZPDecode(namesRaw, 0x11, h.namesUnpacked, nil, names); err != nil {
		return nil, fmt.Errorf("uha: decode names block: %w", err)
	}

	alen := 11 * h.fileCount
	attrsRaw := make([]byte, h.attrsPacked)
	if _, err := r.ReadAt(attrsRaw, h.attrsOff); err != nil {
		return nil, err
	}
	uhaDescramble(attrsRaw)
	attrs := make([]byte, alen)
	if err := uhaLZPDecode(attrsRaw, 0x11, alen, nil, attrs); err != nil {
		return nil, fmt.Errorf("uha: decode attrs block: %w", err)
	}
	if uint16(crc32.ChecksumIEEE(attrs)&0xFFFF) != h.w35 {
		return nil, errors.New("uha: attributes CRC mismatch")
	}

	aux := make([]byte, int(h.fileCount)*4)
	if _, err := r.ReadAt(aux, h.crcOff); err != nil {
		return nil, err
	}
	uhaDescramble(aux)
	w33 := crc32.Update(0, crc32.IEEETable, aux)
	w33 = crc32.Update(w33, crc32.IEEETable, names)
	if uint16(w33&0xFFFF) != h.w33 {
		return nil, errors.New("uha: names/CRC table checksum mismatch")
	}

	dirs := make([]string, h.ndirs)
	p := uint32(0)
	for i := uint32(0); i < uint32(h.ndirs); i++ {
		if p >= h.namesUnpacked {
			return nil, errors.New("uha: truncated directory table")
		}
		ln := uint32(names[p])
		p++
		if p+ln > h.namesUnpacked {
			return nil, errors.New("uha: truncated directory name")
		}
		dirs[i] = strings.ReplaceAll(string(names[p:p+ln]), "\\", "/")
		p += ln
	}

	fc := int(h.fileCount)
	members := make([]uhaMember, fc)
	for f := 0; f < fc; f++ {
		if p >= h.namesUnpacked {
			return nil, errors.New("uha: truncated filename table")
		}
		ln := uint32(names[p])
		p++
		if p+ln > h.namesUnpacked {
			return nil, errors.New("uha: truncated filename")
		}
		dIdx := int(attrs[4*fc+f]) | (int(attrs[5*fc+f]) << 8)
		if dIdx >= len(dirs) {
			return nil, errors.New("uha: invalid directory index")
		}
		fname := strings.ReplaceAll(string(names[p:p+ln]), "\\", "/")
		p += ln
		dir := dirs[dIdx]
		if dir != "" {
			if strings.HasSuffix(dir, "/") {
				fname = dir + fname
			} else {
				fname = dir + "/" + fname
			}
		}
		members[f].name = strings.TrimLeft(fname, "/")
	}

	base := 6 * fc
	var prev uint32
	for f := 0; f < fc; f++ {
		v := uint32(attrs[base+f]) |
			(uint32(attrs[base+fc+f]) << 8) |
			(uint32(attrs[base+2*fc+f]) << 16) |
			(uint32(attrs[base+3*fc+f]) << 24)
		sz := prev - v
		prev = sz
		members[f].size = sz
		dosDate := binary.LittleEndian.Uint16(attrs[2*f : 2*f+2])
		dosTime := binary.LittleEndian.Uint16(attrs[2*fc+2*f : 2*fc+2*f+2])
		members[f].modTime = archtime.FromDOSParts(dosDate, dosTime)
		members[f].dosAttr = attrs[10*fc+f]
		members[f].crc = binary.LittleEndian.Uint32(aux[4*f : 4*f+4])
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if h2, err := parseUHA02Header(r, size); err == nil {
		return format.ProbeResult{
			Confidence: format.ConfidenceExact,
			Variant:    "UHARC 0.2 (" + uha02CodecName(h2.method) + ")",
		}
	}
	h, err := parseUHAHeader(r, size)
	if err != nil {
		// Recognize older UHARC or encrypted headers heuristically if magic matches.
		if size >= uhaHdrLenV6 {
			var sig [4]byte
			if _, rerr := r.ReadAt(sig[:], 0); rerr == nil && sig[0] == 'U' && sig[1] == 'H' && sig[2] == 'A' && (sig[3] == 2 || sig[3] == 3 || sig[3] == 4) {
				return format.ProbeResult{
					Confidence: format.ConfidenceHeuristic,
					Variant:    fmt.Sprintf("UHARC 0.%d", sig[3]),
				}
			}
		}
		return format.ProbeResult{}
	}
	if (h.flags & 0x06) != 0 {
		return format.ProbeResult{
			Confidence: format.ConfidenceHeuristic,
			Variant:    "UHARC 0.6b (encrypted)",
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "UHARC 0.6b (" + uhaCodecName(h.order) + ")",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	if h2, err := parseUHA02Header(r, size); err == nil {
		members, err := readUHA02Members(r, h2)
		if err != nil {
			return nil, err
		}
		method := uha02CodecName(h2.method)
		out := make([]format.Entry, 0, len(members))
		for _, m := range members {
			out = append(out, format.Entry{
				Name:    m.name,
				Size:    int64(m.size),
				ModTime: m.modTime,
				Method:  method,
				CRC:     m.crc,
				HasCRC:  true,
			})
		}
		return out, nil
	}
	h, err := parseUHAHeader(r, size)
	if err != nil {
		return nil, err
	}
	members, err := readUHAMembers(r, h)
	if err != nil {
		return nil, err
	}
	method := uhaCodecName(h.order)
	out := make([]format.Entry, 0, len(members))
	for _, m := range members {
		out = append(out, format.Entry{
			Name:    m.name,
			Size:    int64(m.size),
			ModTime: m.modTime,
			Method:  method,
			CRC:     m.crc,
			HasCRC:  true,
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	if h2, err := parseUHA02Header(r, size); err == nil {
		return extractUHA02(r, size, h2, sink)
	}
	h, err := parseUHAHeader(r, size)
	if err != nil {
		return err
	}
	members, err := readUHAMembers(r, h)
	if err != nil {
		return err
	}
	if h.usize > uhaMaxDecoded {
		return errors.New("uha: archive exceeds maximum decoded size")
	}

	var ends []uint32
	if len(members) > 0 {
		ends = make([]uint32, len(members))
		var total uint64
		for i, m := range members {
			total += uint64(m.size)
			if total > uint64(h.usize) {
				return errors.New("uha: member sizes exceed archive unpacked size")
			}
			ends[i] = uint32(total)
		}
		if total != uint64(h.usize) {
			ends = nil
		}
	}

	solid := make([]byte, h.usize)
	if h.usize > 0 {
		if h.order == uhaOrderStore {
			if h.dataOff+int64(h.usize) > size {
				return errors.New("uha: truncated stored payload")
			}
			if _, err := r.ReadAt(solid, h.dataOff); err != nil {
				return err
			}
		} else {
			packed := make([]byte, h.psize)
			if _, err := r.ReadAt(packed, h.dataOff); err != nil {
				return err
			}
			switch {
			case h.order == uhaOrderRLE:
				err = uhaRLEDecode(packed, solid)
			case h.order >= uhaOrderLZ78Min && h.order <= uhaOrderLZ78Max:
				err = uhaLZ78Decode(packed, h.order, h.usize, solid)
			case h.order >= uhaOrderLZPMin && h.order <= uhaOrderLZPMax:
				err = uhaLZPDecode(packed, int(h.order), h.usize, ends, solid)
			case h.order >= uhaOrderALZMin && h.order <= uhaOrderALZMax:
				err = uhaALZDecode(packed, int(h.order), h.usize, ends, solid)
			case h.order >= uhaOrderPPMMin && h.order <= uhaOrderPPMMax:
				err = uhaPPMDecode(packed, int(h.order), h.usize, ends, solid)
			default:
				err = fmt.Errorf("uha: unsupported compression order %d", h.order)
			}
			if err != nil {
				return err
			}
		}

		if h.family != 0 {
			ppmSwap := h.order >= uhaOrderPPMMin && h.order <= uhaOrderPPMMax
			var ofs uint32
			for _, m := range members {
				sz := m.size
				if uint64(ofs)+uint64(sz) > uint64(len(solid)) {
					break
				}
				chunk := solid[ofs : ofs+sz]
				if (h.family&0x80) != 0 && sz == 513216 {
					uhaRestoreFax(chunk)
				} else if sz >= 1024 {
					exeMatched := false
					if (h.family & 0x01) != 0 {
						exeMatched = uhaRestoreFilter(chunk, ppmSwap)
					}
					if (h.family&0x02) != 0 && !exeMatched {
						uhaRestoreMultimedia(chunk)
					}
				}
				ofs += sz
			}
		}
	}

	method := uhaCodecName(h.order)
	var ofs uint32
	for _, m := range members {
		if uint64(ofs)+uint64(m.size) > uint64(len(solid)) {
			return fmt.Errorf("uha: member %q exceeds decoded stream", m.name)
		}
		data := solid[ofs : ofs+m.size]
		ofs += m.size

		if gotCRC := uhaCRC32Member(data); gotCRC != m.crc {
			return fmt.Errorf("uha: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", m.name, gotCRC, m.crc)
		}

		entry := format.Entry{
			Name:    m.name,
			Size:    int64(m.size),
			ModTime: m.modTime,
			Method:  method,
			CRC:     m.crc,
			HasCRC:  true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
