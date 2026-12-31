// Package imploder implements extraction for Amiga File Imploder archives
// (IMP!, ATN!, EDAM, M.H., BDPI, CHFI, RDC9, Dupa, FLT!, PARA).
package imploder

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/cruncher"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Amiga File Imploder files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "imploder" }
func (f *Format) Name() string         { return "Amiga File Imploder" }
func (f *Format) Extensions() []string { return []string{"imp", "im"} }
func (f *Format) Headerless() bool     { return false }

func headerChecksumAdd(sig string) (uint32, bool) {
	switch sig {
	case "IMP!", "ATN!", "EDAM", "M.H.":
		return 7, true
	case "BDPI":
		return 0x6e8, true
	case "CHFI":
		return 0xfe4, true
	case "RDC9", "Dupa", "FLT!", "PARA":
		return 0, true
	default:
		return 0, false
	}
}

type header struct {
	variant   string
	rawSize   uint32
	endOffset uint32
	addConst  uint32
}

func parseHeader(r io.ReaderAt, size int64, verifyChecksum bool) (*header, error) {
	if size < 0x32 {
		return nil, fmt.Errorf("imploder: file too short")
	}
	var head [12]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	sig := string(head[0:4])
	addConst, ok := headerChecksumAdd(sig)
	if !ok {
		return nil, fmt.Errorf("imploder: invalid magic")
	}
	rawSize := binary.BigEndian.Uint32(head[4:8])
	endOffset := binary.BigEndian.Uint32(head[8:12])
	if (endOffset&1) != 0 || endOffset < 0x0c || rawSize == 0 || int64(endOffset)+0x32 > size {
		return nil, fmt.Errorf("imploder: invalid header sizes")
	}
	if _, err := archiveutil.CheckOutputSize(int64(rawSize), 0); err != nil {
		return nil, err
	}

	if verifyChecksum && addConst != 0 {
		total := int64(endOffset) + 0x32
		buf, err := archiveutil.ReadSlice(r, size, 0, total)
		if err != nil {
			return nil, err
		}
		want := binary.BigEndian.Uint32(buf[endOffset+0x2e : endOffset+0x32])
		sum := addConst
		for i := uint32(0); i < endOffset+0x2e; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(buf[i : i+2]))
		}
		if sum != want {
			return nil, fmt.Errorf("imploder: checksum mismatch (got 0x%08x, want 0x%08x)", sum, want)
		}
	}

	return &header{
		variant:   sig,
		rawSize:   rawSize,
		endOffset: endOffset,
		addConst:  addConst,
	}, nil
}

type impInput struct {
	data []byte
	cur  int
	end  int
	ref  int
}

func newIMPInput(data []byte, endOffset int) (*impInput, error) {
	if endOffset < 12 || endOffset+17 >= len(data) {
		return nil, cruncher.ErrDecompress
	}
	cur := endOffset
	if (data[endOffset+16] & 0x80) == 0 {
		if cur == 0 {
			return nil, cruncher.ErrDecompress
		}
		cur--
	}
	return &impInput{data: data, cur: cur, end: 0, ref: endOffset}, nil
}

func (s *impInput) ReadByte() (byte, error) {
	if s.cur <= s.end {
		return 0, cruncher.ErrDecompress
	}
	s.cur--
	i := s.cur
	var idx int
	switch {
	case i >= 12:
		idx = i
	case i < 4:
		idx = s.ref + i + 8
	case i < 8:
		idx = s.ref + i
	default:
		idx = s.ref + i - 8
	}
	if idx < 0 || idx >= len(s.data) {
		return 0, cruncher.ErrDecompress
	}
	return s.data[idx], nil
}

func (s *impInput) ReadBE16() (uint16, error) { return 0, cruncher.ErrDecompress }
func (s *impInput) ReadLE16() (uint16, error) { return 0, cruncher.ErrDecompress }
func (s *impInput) ReadBE32() (uint32, error) { return 0, cruncher.ErrDecompress }
func (s *impInput) Available() int            { return s.cur - s.end }

func decode(data []byte, h *header) ([]byte, error) {
	in, err := newIMPInput(data, int(h.endOffset))
	if err != nil {
		return nil, err
	}
	br := cruncher.NewMSBBitReader(in)
	readBits := br.ReadBits8
	readBit := func() (uint32, error) { return br.ReadBits8(1) }

	halfByte := data[h.endOffset+17]
	for i := uint(0); i < 7; i++ {
		if (halfByte & (1 << i)) != 0 {
			br.Reset(uint32(halfByte>>(i+1)), uint8(7-i))
			break
		}
	}

	raw, err := archiveutil.AllocOutput(int64(h.rawSize))
	if err != nil {
		return nil, err
	}
	out, err := cruncher.NewBackwardOutput(raw, 0, int(h.rawSize))
	if err != nil {
		return nil, err
	}

	var distValues [2][4]uint32
	for i := 0; i < 8; i++ {
		off := int(h.endOffset) + 18 + i*2
		distValues[i>>2][i&3] = uint32(binary.BigEndian.Uint16(data[off : off+2]))
	}
	var distBits [3][4]uint32
	for i := 0; i < 12; i++ {
		distBits[i>>2][i&3] = uint32(data[int(h.endOffset)+34+i])
	}

	lldTree, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 1, Code: 0b00000, Value: 0},
		cruncher.HuffCode{Length: 2, Code: 0b00010, Value: 1},
		cruncher.HuffCode{Length: 3, Code: 0b00110, Value: 2},
		cruncher.HuffCode{Length: 4, Code: 0b01110, Value: 3},
		cruncher.HuffCode{Length: 5, Code: 0b11110, Value: 4},
		cruncher.HuffCode{Length: 5, Code: 0b11111, Value: 5},
	)
	lldTree2, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 1, Code: 0b00, Value: 0},
		cruncher.HuffCode{Length: 2, Code: 0b10, Value: 1},
		cruncher.HuffCode{Length: 2, Code: 0b11, Value: 2},
	)

	litLens := [4]uint32{6, 10, 10, 18}
	litBits := [3][4]uint32{
		{1, 1, 1, 1},
		{2, 3, 3, 4},
		{4, 5, 7, 14},
	}

	litLength := binary.BigEndian.Uint32(data[h.endOffset+12 : h.endOffset+16])
	for {
		for i := uint32(0); i < litLength; i++ {
			b, err := in.ReadByte()
			if err != nil {
				return nil, err
			}
			if err := out.WriteByte(b); err != nil {
				return nil, err
			}
		}
		if out.EOF() {
			break
		}

		i0, err := lldTree.Decode(readBit)
		if err != nil {
			return nil, err
		}
		sel := i0
		if sel >= 4 {
			sel = 3
		}
		count := i0 + 2
		if count == 6 {
			ex, err := readBits(3)
			if err != nil {
				return nil, err
			}
			count += ex
		} else if count == 7 {
			b, err := in.ReadByte()
			if err != nil {
				return nil, err
			}
			if b == 0 {
				return nil, cruncher.ErrDecompress
			}
			count = uint32(b)
		}

		i1, err := lldTree2.Decode(readBit)
		if err != nil {
			return nil, err
		}
		litLength = i1 + i1
		if litLength == 4 {
			litLength = litLens[sel]
		}
		litEx, err := readBits(litBits[i1][sel])
		if err != nil {
			return nil, err
		}
		litLength += litEx

		i2, err := lldTree2.Decode(readBit)
		if err != nil {
			return nil, err
		}
		var baseDist uint32
		if i2 != 0 {
			baseDist = distValues[i2-1][sel]
		}
		distEx, err := readBits(distBits[i2][sel])
		if err != nil {
			return nil, err
		}
		dist := 1 + baseDist + distEx

		if err := out.Copy(int(dist), int(count)); err != nil {
			return nil, err
		}
	}
	return raw, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".imp", ".im"} {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)]
		}
	}
	return base + ".out"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size, true)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    h.variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size, false)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           int64(h.rawSize),
		CompressedSize: int64(h.endOffset) + 0x32,
		Method:         "Imploder-" + h.variant,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size, true)
	if err != nil {
		return err
	}
	data, err := archiveutil.ReadSlice(r, size, 0, int64(h.endOffset)+0x32)
	if err != nil {
		return err
	}
	raw, err := decode(data, h)
	if err != nil {
		return err
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: int64(h.endOffset) + 0x32,
		Method:         "Imploder-" + h.variant,
	}, bytes.NewReader(raw))
}

// DecodeXPKChunk decompresses a File Imploder payload stored inside an XPK
// IMPL chunk into dst (XPK IMPL omits the trailing 4-byte checksum).
func DecodeXPKChunk(chunk, dst []byte) error {
	if len(chunk) < 0x2e {
		return fmt.Errorf("imploder: XPK chunk too short")
	}
	rawSize := binary.BigEndian.Uint32(chunk[4:8])
	endOffset := binary.BigEndian.Uint32(chunk[8:12])
	if (endOffset&1) != 0 || endOffset < 0x0c || int(endOffset)+0x2e > len(chunk) || int(rawSize) != len(dst) {
		return fmt.Errorf("imploder: invalid XPK chunk header")
	}
	raw, err := decode(chunk, &header{
		variant:   "IMPL",
		rawSize:   rawSize,
		endOffset: endOffset,
	})
	if err != nil {
		return err
	}
	copy(dst, raw)
	return nil
}
