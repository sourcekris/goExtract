// Package ttcomp implements extraction for raw PKWARE DCL Implode (TTComp)
// single-file compressed streams using pkg/codec/dcl.
package ttcomp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for PKWARE DCL Implode (TTComp) raw files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "ttcomp" }
func (f *Format) Name() string         { return "PKWARE DCL Implode (TTComp)" }
func (f *Format) Extensions() []string { return []string{"$xe", "$ll", "ttcomp", "dcl"} }
func (f *Format) Headerless() bool     { return false }

// hasDCLHeaderAndEOF checks the 2-byte DCL Implode header (litType 0..1,
// dictBits 4..6) and verifies the trailing DCL end-of-data symbol (0x01FE0200
// shifted right 0..7 bits with zero trailing pad bits) in the final 4 bytes.
func hasDCLHeaderAndEOF(r io.ReaderAt, size int64) bool {
	if size < 4 {
		return false
	}
	var head [2]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return false
	}
	if head[0] > 1 || head[1] < 4 || head[1] > 6 {
		return false
	}
	var tail [4]byte
	if _, err := r.ReadAt(tail[:], size-4); err != nil {
		return false
	}
	x := binary.LittleEndian.Uint32(tail[:])
	for i := 0; i < 8; i++ {
		if (x & 0xfffffe00) == 0x01fe0200 {
			return true
		}
		x >>= 1
	}
	return false
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// decodeStrict decompresses the entire DCL stream and ensures every input byte
// (within the final bit-padded byte) is consumed with no errors or trailing junk.
func decodeStrict(r io.ReaderAt, size int64, maxOut int64) ([]byte, error) {
	if !hasDCLHeaderAndEOF(r, size) {
		return nil, fmt.Errorf("ttcomp: invalid DCL header or EOF sentinel")
	}
	cr := &countingReader{r: io.NewSectionReader(r, 0, size)}
	dr, err := dcl.NewReader(cr)
	if err != nil {
		return nil, fmt.Errorf("ttcomp: %w", err)
	}
	defer dr.Close()

	limit := maxOut
	if limit <= 0 {
		limit = archiveutil.DefaultMaxMemberBytes + 1
	}
	var out bytes.Buffer
	if _, err := io.Copy(&out, io.LimitReader(dr, limit)); err != nil {
		return nil, fmt.Errorf("ttcomp: decode failed: %w", err)
	}
	if int64(out.Len()) > archiveutil.DefaultMaxMemberBytes {
		return nil, fmt.Errorf("ttcomp: output exceeds safety limit")
	}
	// Verify the DCL stream consumed virtually all of the file (at most 0 trailing bytes).
	if cr.n < size {
		return nil, fmt.Errorf("ttcomp: unexpected trailing data (%d of %d bytes consumed)", cr.n, size)
	}
	return out.Bytes(), nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	if idx := strings.LastIndex(base, ".$"); idx > 0 && idx+2 < len(base) {
		return base[:idx+1] + "e" + base[idx+2:]
	}
	return base + ".out"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if !hasDCLHeaderAndEOF(r, size) {
		return format.ProbeResult{}
	}
	// Validate by decoding the full stream strictly (guarded against huge files in probe).
	if size > 16<<20 {
		return format.ProbeResult{}
	}
	raw, err := decodeStrict(r, size, archiveutil.DefaultMaxMemberBytes+1)
	if err != nil || len(raw) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceHeuristic, Variant: "DCL-Implode"}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	raw, err := decodeStrict(r, size, 0)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: size,
		Method:         "DCL-Implode",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	raw, err := decodeStrict(r, size, 0)
	if err != nil {
		return err
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: size,
		Method:         "DCL-Implode",
	}, bytes.NewReader(raw))
}
