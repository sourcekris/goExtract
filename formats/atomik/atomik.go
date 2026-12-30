// Package atomik implements extraction for Atari ST Atomik Cruncher v3.5
// ("ATM5") compressed files.
package atomik

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic     = "ATM5"
	headerLen = 12
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Atari ST Atomik 3.5 ("ATM5") files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "atomik" }
func (f *Format) Name() string         { return "Atari ST Atomik Cruncher" }
func (f *Format) Extensions() []string { return []string{"atm", "pac"} }
func (f *Format) Headerless() bool     { return false }

var (
	offsetBases = [7]uint32{32, 96, 352, 864, 1888, 3936, 8032}
	offsetXBits = [8]uint32{0, 1, 3, 4, 5, 6, 7, 8}
)

type header struct {
	rawSize    uint32
	packedSize uint32
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < headerLen+6 {
		return nil, fmt.Errorf("atomik: file too short")
	}
	var head [headerLen]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[0:4]) != magic {
		return nil, fmt.Errorf("atomik: invalid magic")
	}
	rawSize := binary.BigEndian.Uint32(head[4:8])
	packedSize := binary.BigEndian.Uint32(head[8:12])
	if rawSize == 0 || packedSize < 6 || int64(headerLen)+int64(packedSize) > size {
		return nil, fmt.Errorf("atomik: invalid header sizes")
	}
	if _, err := archiveutil.CheckOutputSize(int64(rawSize), 0); err != nil {
		return nil, err
	}
	return &header{rawSize: rawSize, packedSize: packedSize}, nil
}

// bitStream implements Atomik 3.5's backward recycled-sentinel bitstream.
type bitStream struct {
	data []byte
	pos  int
	reg  byte
}

func (s *bitStream) takeByte() (byte, error) {
	if s.pos <= 0 {
		return 0, fmt.Errorf("atomik: unexpected EOF")
	}
	s.pos--
	return s.data[s.pos], nil
}

func (s *bitStream) bit() (uint32, error) {
	carry := (s.reg & 0x80) != 0
	s.reg <<= 1
	if s.reg == 0 {
		next, err := s.takeByte()
		if err != nil {
			return 0, err
		}
		b := uint32(0)
		if (next & 0x80) != 0 {
			b = 1
		}
		s.reg = next << 1
		if carry {
			s.reg |= 1
		}
		return b, nil
	}
	if carry {
		return 1, nil
	}
	return 0, nil
}

func (s *bitStream) bits(n uint32) (uint32, error) {
	var acc uint32
	for i := uint32(0); i < n; i++ {
		b, err := s.bit()
		if err != nil {
			return 0, err
		}
		acc = (acc << 1) | b
	}
	return acc, nil
}

type chunkParams struct {
	hasSpec  bool
	specByte byte
	oddTable [7]byte
	hasFreq  bool
	freq     [16]byte
	d3       uint32
	size     int
}

func buildOddTable(specByte byte) [7]byte {
	var odd [7]byte
	d1 := byte(1)
	for i := range odd {
		if d1 == specByte {
			d1 += 2
		}
		odd[i] = d1
		d1 += 2
	}
	return odd
}

func readChunkHeader(s *bitStream) (chunkParams, error) {
	var c chunkParams
	b, err := s.bit()
	if err != nil {
		return c, err
	}
	if b != 0 {
		sb, err := s.takeByte()
		if err != nil {
			return c, err
		}
		c.hasSpec = true
		c.specByte = sb
		c.oddTable = buildOddTable(sb)
	}
	b, err = s.bit()
	if err != nil {
		return c, err
	}
	if b != 0 {
		c.hasFreq = true
		for i := range c.freq {
			fb, err := s.takeByte()
			if err != nil {
				return c, err
			}
			c.freq[i] = fb
		}
	}
	d3b, err := s.takeByte()
	if err != nil {
		return c, err
	}
	c.d3 = uint32(d3b)
	hi, err := s.takeByte()
	if err != nil {
		return c, err
	}
	lo, err := s.takeByte()
	if err != nil {
		return c, err
	}
	c.size = (int(hi) << 8) | int(lo)
	return c, nil
}

func takeLength(s *bitStream, d3 uint32) (uint32, error) {
	for z := uint32(0); z <= d3; z++ {
		b, err := s.bit()
		if err != nil {
			return 0, err
		}
		if b != 0 {
			return z, nil
		}
	}
	v, err := s.bits(4)
	if err != nil {
		return 0, err
	}
	if v != 0 {
		return v + d3, nil
	}
	v, err = s.bits(8)
	if err != nil {
		return 0, err
	}
	if v != 0 {
		return v + 15 + d3, nil
	}
	v, err = s.bits(14)
	if err != nil {
		return 0, err
	}
	return v + 270 + d3, nil
}

func decodeStream(stream []byte, rawSize int) ([]byte, error) {
	s := &bitStream{data: stream, pos: len(stream)}
	picCount, err := s.takeByte()
	if err != nil {
		return nil, err
	}
	if picCount != 0 {
		return nil, fmt.Errorf("atomik: picture-mode (%d frames) not supported", picCount)
	}
	reg, err := s.takeByte()
	if err != nil {
		return nil, err
	}
	s.reg = reg

	out, err := archiveutil.AllocOutput(int64(rawSize))
	if err != nil {
		return nil, err
	}
	write := rawSize

	for {
		ch, err := readChunkHeader(s)
		if err != nil {
			return nil, err
		}
		if ch.size == 0 || ch.size > write {
			return nil, fmt.Errorf("atomik: invalid chunk size %d (remaining %d)", ch.size, write)
		}
		stop := write - ch.size
		for write > stop {
			b, err := s.bit()
			if err != nil {
				return nil, err
			}
			if b == 0 {
				lit, err := s.takeByte()
				if err != nil {
					return nil, err
				}
				write--
				out[write] = lit
				continue
			}

			lenCode, err := takeLength(s, ch.d3)
			if err != nil {
				return nil, err
			}
			var copyLen int
			var sel int
			if lenCode == 0 {
				sp, err := s.bit()
				if err != nil {
					return nil, err
				}
				if sp != 0 {
					v, err := s.bits(4)
					if err != nil {
						return nil, err
					}
					var val byte
					if ch.hasFreq {
						val = ch.freq[v]
					} else {
						if write >= len(out) {
							return nil, fmt.Errorf("atomik: delta underflow")
						}
						prev := out[write]
						delta := byte(v)
						if v >= 8 {
							delta = byte(int(v) - 16)
						}
						val = prev - delta
					}
					write--
					out[write] = val
					continue
				}
				copyLen = 2
				sv, err := s.bits(2)
				if err != nil {
					return nil, err
				}
				sel = int(sv)
			} else {
				copyLen = int(lenCode) + 2
				sv, err := s.bits(3)
				if err != nil {
					return nil, err
				}
				sel = int(sv)
			}

			var offVal uint32
			if ch.hasSpec {
				hi, err := s.bits(offsetXBits[sel] + 1)
				if err != nil {
					return nil, err
				}
				v3, err := s.bits(3)
				if err != nil {
					return nil, err
				}
				var lo uint32
				if v3 < 7 {
					lo = uint32(ch.oddTable[v3])
				} else {
					eb, err := s.bit()
					if err != nil {
						return nil, err
					}
					if eb != 0 {
						ev, err := s.bits(3)
						if err != nil {
							return nil, err
						}
						lo = ev * 2
					} else {
						lo = uint32(ch.specByte)
					}
				}
				offVal = ((hi << 4) & 0xffff) | lo
			} else {
				v, err := s.bits(offsetXBits[sel] + 5)
				if err != nil {
					return nil, err
				}
				offVal = v
			}
			if sel > 0 {
				offVal += offsetBases[sel-1]
			}
			if copyLen > write {
				return nil, fmt.Errorf("atomik: match exceeds output start")
			}
			for i := 0; i < copyLen; i++ {
				write--
				srcIdx := write + int(offVal) + 1
				if srcIdx < 0 || srcIdx >= len(out) {
					return nil, fmt.Errorf("atomik: match source out of bounds")
				}
				out[write] = out[srcIdx]
			}
		}
		if write != stop {
			return nil, fmt.Errorf("atomik: match overshot chunk boundary")
		}
		if s.pos == 0 {
			break
		}
	}
	if write != 0 {
		return nil, fmt.Errorf("atomik: incomplete output (%d bytes remaining)", write)
	}
	return out, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".atm", ".atm5"} {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)]
		}
	}
	return base + ".out"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseHeader(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "ATM5"}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           int64(h.rawSize),
		CompressedSize: int64(h.packedSize) + headerLen,
		Method:         "Atomik-3.5",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	stream, err := archiveutil.ReadSlice(r, size, headerLen, int64(h.packedSize))
	if err != nil {
		return err
	}
	raw, err := decodeStream(stream, int(h.rawSize))
	if err != nil {
		return err
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: int64(h.packedSize) + headerLen,
		Method:         "Atomik-3.5",
	}, bytes.NewReader(raw))
}
