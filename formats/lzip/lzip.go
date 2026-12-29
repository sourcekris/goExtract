package lzip

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"strings"

	tarfmt "github.com/sourcekris/goExtract/formats/tar"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/lzma"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements native Lzip (.lz) and single-step compound .tar.lz / .tlz
// extraction using pure-Go pkg/codec/lzma and archive/tar.
type Format struct{}

func (f *Format) ID() string           { return "lzip" }
func (f *Format) Name() string         { return "Lzip Compressed File" }
func (f *Format) Extensions() []string { return []string{"lz", "tlz"} }
func (f *Format) Headerless() bool     { return false }

const (
	lzipMagic      = "LZIP"
	lzipVersion    = 1
	lzipHeaderSize = 6
	lzipFooterSize = 20
	lzipMinMember  = lzipHeaderSize + 5 + lzipFooterSize // 31 bytes minimum
	minDictSize    = 4096
	maxDictSize    = 512 << 20
)

func parseDictSize(ds byte) (uint32, bool) {
	exp := ds & 0x1F
	if exp < 12 || exp > 29 {
		return 0, false
	}
	base := uint32(1) << exp
	dictSize := base - (base/16)*uint32(ds>>5)
	if dictSize < minDictSize || dictSize > maxDictSize {
		return 0, false
	}
	return dictSize, true
}

// countingByteReader wraps a SectionReader without read-ahead so we know the
// exact byte offset where the LZMA1 EOPM stream terminates.
type countingByteReader struct {
	r   io.ReaderAt
	off int64
	end int64
	n   int64
	buf [1]byte
}

func (c *countingByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	rem := c.end - (c.off + c.n)
	if rem <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	k, err := c.r.ReadAt(p, c.off+c.n)
	c.n += int64(k)
	return k, err
}

func (c *countingByteReader) ReadByte() (byte, error) {
	if c.off+c.n >= c.end {
		return 0, io.EOF
	}
	k, err := c.r.ReadAt(c.buf[:], c.off+c.n)
	if k == 1 {
		c.n++
		return c.buf[0], nil
	}
	if err == nil {
		return 0, io.EOF
	}
	return 0, err
}

// DecodeStream decodes a single- or multi-member Lzip stream from r[0..size)
// with full CRC-32, data-size, and member-size trailer verification.
// If maxOut > 0, decoding stops once maxOut bytes have been produced (used for
// bounded probing).
func DecodeStream(r io.ReaderAt, size int64, maxOut int64) ([]byte, error) {
	if size < lzipHeaderSize+lzipFooterSize {
		return nil, fmt.Errorf("lzip: input too small (%d bytes)", size)
	}
	limit := maxOut
	if limit <= 0 {
		limit = archiveutil.DefaultMaxMemberBytes
	}

	var out bytes.Buffer
	off := int64(0)
	members := 0

	for off < size {
		// Trailing zeros or non-LZIP data after at least one valid member:
		// per the GNU Lzip spec, ignore trailing garbage after valid members.
		if size-off < lzipHeaderSize+lzipFooterSize {
			if members > 0 {
				break
			}
			return nil, fmt.Errorf("lzip: truncated member at offset %d", off)
		}
		var hdr [lzipHeaderSize]byte
		if _, err := r.ReadAt(hdr[:], off); err != nil {
			return nil, fmt.Errorf("lzip: read header at %d: %w", off, err)
		}
		if string(hdr[0:4]) != lzipMagic {
			if members > 0 {
				break
			}
			return nil, fmt.Errorf("lzip: invalid magic at offset %d", off)
		}
		if hdr[4] != lzipVersion {
			return nil, fmt.Errorf("lzip: unsupported version %d", hdr[4])
		}
		dictSize, ok := parseDictSize(hdr[5])
		if !ok {
			return nil, fmt.Errorf("lzip: invalid dictionary size byte 0x%02x", hdr[5])
		}

		// Fixed LZMA1 properties for Lzip: lc=3, lp=0, pb=2 -> 0x5D.
		var props5 [5]byte
		props5[0] = 0x5D
		binary.LittleEndian.PutUint32(props5[1:5], dictSize)

		remainingLimit := limit - int64(out.Len())
		if remainingLimit < 0 {
			remainingLimit = 0
		}
		cbr := &countingByteReader{
			r:   r,
			off: off + lzipHeaderSize,
			end: size,
		}
		// If we're doing a bounded prefix probe (maxOut > 0), decode up to
		// remainingLimit bytes cleanly (even mid-match) without requiring the trailer.
		var dec []byte
		var err error
		if maxOut > 0 {
			dec, err = lzma.DecodeRawPrefix(cbr, props5, remainingLimit)
		} else {
			dec, err = lzma.DecodeRaw(cbr, props5, -1, remainingLimit)
		}
		if err != nil {
			return nil, fmt.Errorf("lzip: member %d lzma decode: %w", members, err)
		}
		out.Write(dec)
		members++
		if maxOut > 0 && int64(out.Len()) >= maxOut {
			return out.Bytes()[:maxOut], nil
		}

		// Locate and verify the 20-byte member trailer immediately following
		// the LZMA1 stream. Depending on encoder range-coder flush, the
		// stream ends at cbr.n (or rarely with 0..1 trailing flush bytes),
		// so check trailer at cbr.n first and verify memberSize == 6 + consumed + 20.
		trailerOff := off + lzipHeaderSize + cbr.n
		if trailerOff+lzipFooterSize > size {
			return nil, fmt.Errorf("lzip: truncated trailer for member %d", members-1)
		}
		var tr [lzipFooterSize]byte
		if _, err := r.ReadAt(tr[:], trailerOff); err != nil {
			return nil, fmt.Errorf("lzip: read trailer: %w", err)
		}
		wantCRC := binary.LittleEndian.Uint32(tr[0:4])
		wantDataSize := binary.LittleEndian.Uint64(tr[4:12])
		wantMemberSize := binary.LittleEndian.Uint64(tr[12:20])

		// In case the LZMA range decoder stopped before consuming the final
		// flush byte(s) of the range coder, check if advancing by 1..2 bytes
		// yields an exact memberSize + dataSize + CRC match.
		gotCRC := crc32.ChecksumIEEE(dec)
		gotDataSize := uint64(len(dec))
		matched := wantCRC == gotCRC &&
			wantDataSize == gotDataSize &&
			wantMemberSize == uint64(lzipHeaderSize+cbr.n+lzipFooterSize)
		if !matched {
			for delta := int64(1); delta <= 4; delta++ {
				altOff := trailerOff + delta
				if altOff+lzipFooterSize > size {
					break
				}
				var alt [lzipFooterSize]byte
				if _, err := r.ReadAt(alt[:], altOff); err != nil {
					break
				}
				cCRC := binary.LittleEndian.Uint32(alt[0:4])
				cData := binary.LittleEndian.Uint64(alt[4:12])
				cMem := binary.LittleEndian.Uint64(alt[12:20])
				if cCRC == gotCRC && cData == gotDataSize &&
					cMem == uint64(lzipHeaderSize+cbr.n+delta+lzipFooterSize) {
					wantCRC, wantDataSize, wantMemberSize = cCRC, cData, cMem
					trailerOff = altOff
					matched = true
					break
				}
			}
		}
		if !matched {
			if wantCRC != gotCRC {
				return nil, fmt.Errorf("lzip: CRC-32 mismatch (got 0x%08x, want 0x%08x)", gotCRC, wantCRC)
			}
			if wantDataSize != gotDataSize {
				return nil, fmt.Errorf("lzip: data size mismatch (got %d, want %d)", gotDataSize, wantDataSize)
			}
			return nil, fmt.Errorf("lzip: member size mismatch (got %d, want %d)",
				lzipHeaderSize+cbr.n+lzipFooterSize, wantMemberSize)
		}

		off = trailerOff + lzipFooterSize
	}
	if members == 0 {
		return nil, fmt.Errorf("lzip: no valid members found")
	}
	return out.Bytes(), nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < lzipMinMember {
		return format.ProbeResult{}
	}
	var hdr [lzipHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if string(hdr[0:4]) != lzipMagic || hdr[4] != lzipVersion {
		return format.ProbeResult{}
	}
	if _, ok := parseDictSize(hdr[5]); !ok {
		return format.ProbeResult{}
	}
	peek, err := DecodeStream(r, size, 512)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := "lzip"
	if len(peek) >= 512 {
		if _, ok := tarfmt.IsTarHeader(peek[:512]); ok {
			variant = "tar.lz"
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func derivedOutputName(origName string) string {
	if origName != "" {
		low := strings.ToLower(origName)
		if strings.HasSuffix(low, ".lz") && len(origName) > 3 {
			return origName[:len(origName)-3]
		}
		return origName + ".out"
	}
	return "output"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	raw, err := DecodeStream(r, size, 0)
	if err != nil {
		return nil, err
	}
	if len(raw) >= 512 {
		if _, ok := tarfmt.IsTarHeader(raw[:512]); ok {
			return tarfmt.ListStream(bytes.NewReader(raw))
		}
	}
	return []format.Entry{{
		Name:           derivedOutputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: size,
		Method:         "LZMA (Lzip)",
		CRC:            crc32.ChecksumIEEE(raw),
		HasCRC:         true,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	raw, err := DecodeStream(r, size, 0)
	if err != nil {
		return err
	}
	if len(raw) >= 512 {
		if _, ok := tarfmt.IsTarHeader(raw[:512]); ok {
			return tarfmt.ExtractStream(bytes.NewReader(raw), sink)
		}
	}
	entry := format.Entry{
		Name:           derivedOutputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: size,
		Method:         "LZMA (Lzip)",
		CRC:            crc32.ChecksumIEEE(raw),
		HasCRC:         true,
	}
	return sink.WriteEntry(entry, bytes.NewReader(raw))
}
