// Package amipack implements extraction for Amiga AmiPack ("AMPK") multi-file
// archives with directory trees, supporting Stored (0), Medium (1, 17-bit
// adaptive LZARI arithmetic+LZSS), Fast (2, 4 KiB Okumura LZSS), and Slow (3,
// Okumura LZHUF) compression methods.
package amipack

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
	magic         = "AMPK"
	headSize      = 20
	entryHeadSize = 6
	fileHeadSize  = 18

	entryLeaveDir = 0
	entryNewDir   = 1
	entryFile     = 2
)

var methodNames = [4]string{"Stored", "Medium", "Fast", "Slow"}

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Amiga AmiPack (.ampk) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "amipack" }
func (f *Format) Name() string         { return "Amiga AmiPack" }
func (f *Format) Extensions() []string { return []string{"ampk"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name       string
	isDir      bool
	crunchType uint8
	origSize   int64
	packedSize int64
	dataOff    int64
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < headSize+entryHeadSize {
		return nil, fmt.Errorf("amipack: file too short")
	}
	var head [headSize]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[0:4]) != magic {
		return nil, fmt.Errorf("amipack: invalid magic")
	}

	var members []member
	var dirStack []string
	pos := int64(headSize)
	var skip int64
	var et [entryHeadSize]byte
	var fl [fileHeadSize]byte

	for pos < size {
		if pos+entryHeadSize > size {
			if len(members) > 0 {
				break
			}
			return nil, fmt.Errorf("amipack: truncated entry header at %d", pos)
		}
		if _, err := r.ReadAt(et[:], pos); err != nil {
			return nil, err
		}
		pos += entryHeadSize

		dirSize := binary.BigEndian.Uint32(et[2:6])
		// Handle AmiPack's stored-file trailing-junk quirk when a stored file
		// is the last entry in a directory (matches libxad AMPK.c).
		if skip > 0 && (et[0] > entryFile ||
			(et[0] == entryNewDir && dirSize >= 0x01000000) ||
			(et[0] != entryNewDir && dirSize != 0)) {
			pos += skip - entryHeadSize
			if pos < size {
				if pos+entryHeadSize > size {
					break
				}
				if _, err := r.ReadAt(et[:], pos); err != nil {
					return nil, err
				}
				pos += entryHeadSize
				if et[0] != entryLeaveDir || binary.BigEndian.Uint32(et[2:6]) != 0 {
					return nil, fmt.Errorf("amipack: expected leave-dir after stored file skip")
				}
			} else {
				skip = 0
				break
			}
		}
		skip = 0

		switch et[0] {
		case entryLeaveDir:
			if len(dirStack) > 0 {
				dirStack = dirStack[:len(dirStack)-1]
			}

		case entryNewDir:
			nameLen := int64(et[1])
			if nameLen == 0 || pos+nameLen > size {
				return nil, fmt.Errorf("amipack: invalid directory name at %d", pos)
			}
			nb := make([]byte, nameLen)
			if _, err := r.ReadAt(nb, pos); err != nil {
				return nil, err
			}
			pos += nameLen
			seg := strings.Trim(strings.ReplaceAll(string(nb), `\`, "/"), "/")
			dirStack = append(dirStack, seg)
			fullName, err := archiveutil.CleanName([]byte(strings.Join(dirStack, "/")))
			if err != nil || fullName == "" {
				return nil, fmt.Errorf("amipack: invalid directory path")
			}
			members = append(members, member{
				name:  fullName,
				isDir: true,
			})

		case entryFile:
			nameLen := int64(et[1])
			if nameLen == 0 || pos+nameLen+fileHeadSize > size {
				return nil, fmt.Errorf("amipack: truncated file entry at %d", pos)
			}
			nb := make([]byte, nameLen)
			if _, err := r.ReadAt(nb, pos); err != nil {
				return nil, err
			}
			pos += nameLen
			if _, err := r.ReadAt(fl[:], pos); err != nil {
				return nil, err
			}
			pos += fileHeadSize

			origSize := int64(binary.BigEndian.Uint32(fl[0:4]))
			crunchedField := int64(binary.BigEndian.Uint32(fl[4:8]))
			crunchType := fl[8]
			commentSize := int64(fl[16])
			if crunchType > 3 {
				return nil, fmt.Errorf("amipack: unsupported crunch type %d", crunchType)
			}
			if pos+commentSize > size {
				return nil, fmt.Errorf("amipack: truncated file comment")
			}
			pos += commentSize

			packedSize := crunchedField
			if crunchType == 0 {
				packedSize = origSize
			}
			if packedSize < 0 || pos+packedSize > size {
				return nil, fmt.Errorf("amipack: file payload exceeds archive bounds")
			}
			if _, err := archiveutil.CheckOutputSize(origSize, 0); err != nil {
				return nil, err
			}

			rawPath := string(nb)
			if len(dirStack) > 0 {
				rawPath = strings.Join(dirStack, "/") + "/" + rawPath
			}
			fullName, err := archiveutil.CleanName([]byte(rawPath))
			if err != nil || fullName == "" {
				return nil, fmt.Errorf("amipack: invalid file path %q", rawPath)
			}
			members = append(members, member{
				name:       fullName,
				crunchType: crunchType,
				origSize:   origSize,
				packedSize: packedSize,
				dataOff:    pos,
			})
			skip = crunchedField - packedSize
			pos += packedSize

		default:
			if len(members) > 0 {
				return members, nil
			}
			return nil, fmt.Errorf("amipack: unknown entry type %d at %d", et[0], pos-entryHeadSize)
		}
	}

	if len(members) == 0 {
		return nil, fmt.Errorf("amipack: no members found")
	}
	return members, nil
}

// decodeAMPK1 implements AmiPack Method 1 ("medium": 17-bit adaptive LZARI
// arithmetic coder + 4 KiB LZSS, matching libxad AMPK.c DecrAMPK1).
func decodeAMPK1(comp []byte, origSize int) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	var charToSym [314]uint16
	var symToChar [315]uint16
	var symFreq [315]uint16
	var symCum [315]uint16
	var posCum [4097]uint16
	var win [4096]byte

	for i := 314; i >= 1; i-- {
		charToSym[i-1] = uint16(i)
		symToChar[i] = uint16(i - 1)
		symFreq[i] = 1
		symCum[i-1] = symCum[i] + symFreq[i]
	}
	for i := 4096; i >= 1; i-- {
		posCum[i-1] = posCum[i] + uint16(10000/(i+200))
	}
	k := 0xfc4 // 4096 - 60
	for i := 0; i < k; i++ {
		win[i] = ' '
	}

	// MSB bit reader with zero-padding past EOF (XADIOF_NOINENDERR).
	pos := 0
	var bitBuf uint32
	bitCnt := 0
	getBits := func(n int) uint32 {
		for bitCnt < n {
			var b byte
			if pos < len(comp) {
				b = comp[pos]
				pos++
			}
			bitBuf = (bitBuf << 8) | uint32(b)
			bitCnt += 8
		}
		bitCnt -= n
		return (bitBuf >> uint(bitCnt)) & ((uint32(1) << uint(n)) - 1)
	}

	u := uint32(0)
	v := getBits(17)
	w := uint32(0x20000)

	out := make([]byte, 0, origSize)
	for len(out) < origSize {
		rng := w - u
		r := ((uint32(symCum[0])*(v-u+1)) - 1) / rng
		j := uint32(1)
		s := uint32(314)
		for j < s {
			t := (s + j) >> 1
			if uint32(symCum[t]) > r {
				j = t + 1
			} else {
				s = t
			}
		}
		w = (uint32(symCum[j-1])*rng)/uint32(symCum[0]) + u
		u += (rng * uint32(symCum[j])) / uint32(symCum[0])

		for {
			if u >= 0x10000 {
				u -= 0x10000
				w -= 0x10000
				v -= 0x10000
			} else if u >= 0x8000 && w <= 0x18000 {
				u -= 0x8000
				w -= 0x8000
				v -= 0x8000
			} else if w > 0x10000 {
				break
			}
			u <<= 1
			w <<= 1
			v = (v << 1) | getBits(1)
		}

		sym := symToChar[j]
		if symCum[0] >= 0x7fff {
			var acc uint16
			for idx := 314; idx >= 1; idx-- {
				symCum[idx] = acc
				symFreq[idx] = (symFreq[idx] + 1) >> 1
				acc += symFreq[idx]
			}
			symCum[0] = acc
		}
		ri := j
		for symFreq[ri] == symFreq[ri-1] {
			ri--
		}
		if ri < j {
			chR := symToChar[ri]
			chJ := symToChar[j]
			symToChar[ri] = chJ
			symToChar[j] = chR
			charToSym[chR] = uint16(j)
			charToSym[chJ] = uint16(ri)
		}
		symFreq[ri]++
		for ri > 0 {
			ri--
			symCum[ri]++
		}

		if sym < 0x100 {
			b := byte(sym)
			win[k] = b
			k = (k + 1) & 0xfff
			out = append(out, b)
		} else {
			l := w - u
			r := ((uint32(posCum[0])*(v-u+1)) - 1) / l
			pj := uint32(1)
			ps := uint32(0x1000)
			for pj < ps {
				t := (ps + pj) >> 1
				if uint32(posCum[t]) > r {
					pj = t + 1
				} else {
					ps = t
				}
			}
			pj--
			w = (uint32(posCum[pj])*l)/uint32(posCum[0]) + u
			u += (l * uint32(posCum[pj+1])) / uint32(posCum[0])

			for {
				if u >= 0x10000 {
					u -= 0x10000
					w -= 0x10000
					v -= 0x10000
				} else if u >= 0x8000 && w <= 0x18000 {
					u -= 0x8000
					w -= 0x8000
					v -= 0x8000
				} else if w > 0x10000 {
					break
				}
				u <<= 1
				w <<= 1
				v = (v << 1) | getBits(1)
			}

			srcStart := k - int(pj) - 1
			matchLen := int(sym) - 253
			for n := 0; n < matchLen && len(out) < origSize; n++ {
				b := win[(srcStart+n)&0xfff]
				win[k] = b
				k = (k + 1) & 0xfff
				out = append(out, b)
			}
		}
	}
	return out, nil
}

func decodeMember(comp []byte, m member) ([]byte, error) {
	if m.origSize == 0 {
		return nil, nil
	}
	capHint, err := archiveutil.CheckOutputSize(m.origSize, 0)
	if err != nil {
		return nil, fmt.Errorf("amipack: %q: %w", m.name, err)
	}
	switch m.crunchType {
	case 0:
		if int64(len(comp)) < m.origSize {
			return nil, fmt.Errorf("amipack: truncated stored file %q", m.name)
		}
		return comp[:m.origSize], nil
	case 1:
		return decodeAMPK1(comp, int(m.origSize))
	case 2:
		var out bytes.Buffer
		out.Grow(capHint)
		if err := lzhuf.DecodeAFX(bytes.NewReader(comp), &out, m.origSize); err != nil {
			return nil, err
		}
		if int64(out.Len()) != m.origSize {
			return nil, fmt.Errorf("amipack: fast size mismatch for %q", m.name)
		}
		return out.Bytes(), nil
	case 3:
		var out bytes.Buffer
		out.Grow(capHint)
		if err := lzhuf.DecodeLZHUF(bytes.NewReader(comp), &out, m.origSize); err != nil {
			return nil, err
		}
		if int64(out.Len()) != m.origSize {
			return nil, fmt.Errorf("amipack: slow size mismatch for %q", m.name)
		}
		return out.Bytes(), nil
	default:
		return nil, fmt.Errorf("amipack: unknown method %d", m.crunchType)
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, len(members))
	for i, m := range members {
		meth := ""
		if !m.isDir {
			meth = methodNames[m.crunchType]
		}
		entries[i] = format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.packedSize,
			IsDir:          m.isDir,
			Method:         meth,
		}
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:  m.name,
				IsDir: true,
			}, nil); err != nil {
				return err
			}
			continue
		}
		comp, err := archiveutil.ReadSlice(r, size, m.dataOff, m.packedSize)
		if err != nil {
			return err
		}
		raw, err := decodeMember(comp, m)
		if err != nil {
			return err
		}
		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(raw)),
			CompressedSize: m.packedSize,
			Method:         methodNames[m.crunchType],
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
