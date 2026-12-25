package crlzh

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic0 = 0x76
	magic1 = 0xfd

	lzN       = 4096
	lzF       = 60
	threshold = 2
	nChar     = 256 + 1 - threshold + lzF // 315 (256 literals + EOF 0x100 + 58 match lengths)
	lzT       = nChar*2 - 1               // 629
	lzR       = lzT - 1                   // 628
	maxFreq   = 0x8000
)

func init() {
	format.Register(&Format{})
}

// Format implements CP/M CrLZH v1 & v2 (76 FD / .yyy) extraction.
type Format struct{}

func (f *Format) ID() string           { return "crlzh" }
func (f *Format) Name() string         { return "CP/M CrLZH (LZHUF)" }
func (f *Format) Extensions() []string { return []string{"yyy"} }
func (f *Format) Headerless() bool     { return false }

type crlzhHeader struct {
	name        string
	oldVersion  bool
	hasChecksum bool
	dataOffset  int64
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := "v2"
	if hdr.oldVersion {
		variant = "v1"
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variant}
}

func parseHeader(r io.ReaderAt, size int64) (*crlzhHeader, error) {
	if size < 9 {
		return nil, fmt.Errorf("crlzh: file too small (%d bytes)", size)
	}
	scanLen := size
	if scanLen > 320 {
		scanLen = 320
	}
	buf := make([]byte, scanLen)
	if _, err := r.ReadAt(buf, 0); err != nil {
		return nil, err
	}
	if buf[0] != magic0 || buf[1] != magic1 {
		return nil, fmt.Errorf("crlzh: invalid magic %02x %02x", buf[0], buf[1])
	}
	if buf[2] == 0 {
		return nil, fmt.Errorf("crlzh: empty filename")
	}

	nulIdx := bytes.IndexByte(buf[2:], 0)
	if nulIdx < 0 {
		return nil, fmt.Errorf("crlzh: unterminated filename")
	}
	fnEnd := 2 + nulIdx
	if int64(fnEnd+5) > size {
		return nil, fmt.Errorf("crlzh: truncated metadata header")
	}

	verRef := buf[fnEnd+1]
	verSig := buf[fnEnd+2]
	errDetect := buf[fnEnd+3]
	if verRef < 0x10 || verRef > 0x2f || verSig < 0x10 || verSig > 0x2f {
		return nil, fmt.Errorf("crlzh: invalid revision bytes 0x%02x 0x%02x", verRef, verSig)
	}

	name := cleanCPMName(buf[2:fnEnd])
	if name == "" {
		return nil, fmt.Errorf("crlzh: invalid filename")
	}

	return &crlzhHeader{
		name:        name,
		oldVersion:  (verSig & 0xf0) == 0x10,
		hasChecksum: errDetect == 0,
		dataOffset:  int64(fnEnd + 5),
	}, nil
}

func cleanCPMName(raw []byte) string {
	var b strings.Builder
	foundDot := false
	extChars := 0
	inComment := false
	for _, c := range raw {
		c &= 0x7f
		if c == 0x01 {
			break
		}
		if inComment {
			if c == ']' {
				inComment = false
			}
			continue
		}
		if c == '[' {
			inComment = true
			continue
		}
		if foundDot && extChars >= 3 {
			continue
		}
		if c < 0x20 || c > 0x7e {
			return ""
		}
		b.WriteByte(c)
		if foundDot {
			extChars++
		} else if c == '.' {
			foundDot = true
		}
	}
	name := strings.TrimRight(b.String(), " ")
	if strings.HasSuffix(name, ".") && !strings.HasSuffix(name, "..") {
		name = strings.TrimSuffix(name, ".")
	}
	return name
}

func dCodeAndLen(n uint32) (dCode uint32, dLen int) {
	switch {
	case n < 32:
		return 0, 3
	case n < 80:
		return (n - 16) >> 4, 4
	case n < 144:
		return (n - 48) >> 3, 5
	case n < 192:
		return (n - 96) >> 2, 6
	case n < 240:
		return (n - 144) >> 1, 7
	default:
		return n - 192, 8
	}
}

func decodePayload(r io.ReaderAt, size int64, hdr *crlzhHeader) ([]byte, uint16, error) {
	sr := io.NewSectionReader(r, hdr.dataOffset, size-hdr.dataOffset)
	br := bitreader.NewMSB(sr)

	bitnum := uint(5)
	if hdr.oldVersion {
		bitnum = 6
	}

	var window [lzN]byte
	for i := 0; i < lzN-lzF; i++ {
		window[i] = ' '
	}
	k := lzN - lzF

	var freq [lzT + 1]uint16
	var son [lzT]uint16
	var parent [lzT + nChar]uint16

	for i := 0; i < nChar; i++ {
		freq[i] = 1
		son[i] = uint16(lzT + i)
		parent[lzT+i] = uint16(i)
	}
	for i, j := nChar, 0; i <= lzR; i, j = i+1, j+2 {
		freq[i] = freq[j] + freq[j+1]
		son[i] = uint16(j)
		parent[j] = uint16(i)
		parent[j+1] = uint16(i)
	}
	freq[lzT] = maxFreq

	var out bytes.Buffer
	for {
		i := int(son[lzR])
		for i < lzT {
			b, err := br.ReadBit()
			if err != nil {
				if errors.Is(err, io.EOF) {
					goto done
				}
				return nil, 0, err
			}
			i = int(son[i+int(b)])
		}

		// Rebuild Huffman tree if root frequency reached maxFreq.
		if freq[lzR] == maxFreq {
			j := 0
			for n := 0; n < lzT; n++ {
				if son[n] >= lzT {
					freq[j] = (freq[n] + 1) >> 1
					son[j] = son[n]
					j++
				}
			}
			for n, j := 0, nChar; j < lzT; n, j = n+2, j+1 {
				o := freq[n] + freq[n+1]
				freq[j] = o
				l := j - 1
				for o < freq[l] {
					l--
				}
				l++
				copy(freq[l+1:j+1], freq[l:j])
				freq[l] = o
				copy(son[l+1:j+1], son[l:j])
				son[l] = uint16(n)
			}
			for n := 0; n < lzT; n++ {
				j := int(son[n])
				parent[j] = uint16(n)
				if j < lzT {
					parent[j+1] = uint16(n)
				}
			}
		}

		// Increment frequency along path to root.
		o := int(parent[i])
		for {
			freq[o]++
			fv := freq[o]
			l := o + 1
			if fv > freq[l] {
				for fv > freq[l+1] {
					l++
				}
				freq[o] = freq[l]
				freq[l] = fv

				j := int(son[o])
				parent[j] = uint16(l)
				if j < lzT {
					parent[j+1] = uint16(l)
				}
				m := int(son[l])
				son[l] = uint16(j)
				parent[m] = uint16(o)
				if m < lzT {
					parent[m+1] = uint16(o)
				}
				son[o] = uint16(m)
				o = l
			}
			o = int(parent[o])
			if o == 0 {
				break
			}
		}

		sym := i - lzT
		if sym < 0x100 {
			window[k] = byte(sym)
			k = (k + 1) & 0xfff
			out.WriteByte(byte(sym))
		} else if sym == 0x100 {
			// CrLZH end-of-stream indicator.
			break
		} else {
			rawPos, err := br.ReadBits(8)
			if err != nil {
				return nil, 0, err
			}
			dCode, dLen := dCodeAndLen(rawPos)
			m := dLen - int(8-bitnum)
			extra, err := br.ReadBits(m)
			if err != nil {
				return nil, 0, err
			}
			mask := uint32((1 << bitnum) - 1)
			dist := int((dCode << bitnum) | (((rawPos << uint(m)) | extra) & mask))
			src := (k - dist - 1) & 0xfff
			matchLen := sym - (256 - threshold)
			for j := 0; j < matchLen; j++ {
				b := window[(src+j)&0xfff]
				window[k] = b
				k = (k + 1) & 0xfff
				out.WriteByte(b)
			}
		}
	}

done:
	raw := out.Bytes()
	calcSum := crc16.Sum16(raw)
	if hdr.hasChecksum {
		br.AlignByte()
		lo, err1 := br.ReadBits(8)
		hi, err2 := br.ReadBits(8)
		if err1 == nil && err2 == nil {
			want := uint16(lo | (hi << 8))
			if calcSum != want {
				return nil, 0, fmt.Errorf("crlzh: checksum mismatch for %q (expected 0x%04X, got 0x%04X)", hdr.name, want, calcSum)
			}
		}
	}
	return raw, calcSum, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	raw, sum, err := decodePayload(r, size, hdr)
	if err != nil {
		return nil, err
	}
	method := "CrLZH v2 (LZHUF)"
	if hdr.oldVersion {
		method = "CrLZH v1 (LZHUF)"
	}
	return []format.Entry{{
		Name:           hdr.name,
		Size:           int64(len(raw)),
		CompressedSize: size - hdr.dataOffset,
		Method:         method,
		CRC:            uint32(sum),
		HasCRC:         hdr.hasChecksum,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	raw, sum, err := decodePayload(r, size, hdr)
	if err != nil {
		return err
	}
	method := "CrLZH v2 (LZHUF)"
	if hdr.oldVersion {
		method = "CrLZH v1 (LZHUF)"
	}
	entry := format.Entry{
		Name:           hdr.name,
		Size:           int64(len(raw)),
		CompressedSize: size - hdr.dataOffset,
		Method:         method,
		CRC:            uint32(sum),
		HasCRC:         hdr.hasChecksum,
	}
	return sink.WriteEntry(entry, bytes.NewReader(raw))
}
