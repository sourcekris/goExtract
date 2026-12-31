// Package mszp implements extraction for Microsoft MSZP chunked MSZIP
// (DEFLATE with "CK" block headers) single-file compressed streams.
package mszp

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic      = "mszp"
	headerSize = 12
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Microsoft MSZP files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "mszp" }
func (f *Format) Name() string         { return "Microsoft MSZP" }
func (f *Format) Extensions() []string { return []string{"mszp"} }
func (f *Format) Headerless() bool     { return false }

type chunkRec struct {
	rawLen  int
	compLen int
	dataOff int64
}

type header struct {
	rawSize   uint32
	blockSize uint32
	chunks    []chunkRec
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < headerSize+6 {
		return nil, fmt.Errorf("mszp: file too short")
	}
	var head [headerSize]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[0:4]) != magic {
		return nil, fmt.Errorf("mszp: invalid magic")
	}
	rawSize := binary.LittleEndian.Uint32(head[4:8])
	blockSize := binary.LittleEndian.Uint32(head[8:12])
	if rawSize == 0 || blockSize == 0 || blockSize > 65536 {
		return nil, fmt.Errorf("mszp: invalid header sizes (raw=%d block=%d)", rawSize, blockSize)
	}
	if _, err := archiveutil.CheckOutputSize(int64(rawSize), 0); err != nil {
		return nil, err
	}

	var chunks []chunkRec
	var sumRaw int64
	pos := int64(headerSize)
	var chHdr [6]byte
	for pos+2 <= size {
		readLen := int64(6)
		if size-pos < readLen {
			readLen = size - pos
		}
		if _, err := r.ReadAt(chHdr[:readLen], pos); err != nil {
			return nil, err
		}
		chunkRaw := int(binary.LittleEndian.Uint16(chHdr[0:2]))
		if chunkRaw == 0 {
			pos += 2
			break
		}
		if readLen < 6 {
			return nil, fmt.Errorf("mszp: truncated chunk header at %d", pos)
		}
		chunkComp := int(binary.LittleEndian.Uint16(chHdr[2:4]))
		if chunkComp < 2 || chHdr[4] != 'C' || chHdr[5] != 'K' {
			return nil, fmt.Errorf("mszp: invalid MSZIP chunk header at %d", pos)
		}
		if pos+4+int64(chunkComp) > size {
			return nil, fmt.Errorf("mszp: chunk at %d exceeds file bounds", pos)
		}
		if uint32(chunkRaw) > blockSize {
			return nil, fmt.Errorf("mszp: chunk raw size %d exceeds block size %d", chunkRaw, blockSize)
		}
		chunks = append(chunks, chunkRec{
			rawLen:  chunkRaw,
			compLen: chunkComp - 2, // exclude 2-byte "CK" signature
			dataOff: pos + 6,
		})
		sumRaw += int64(chunkRaw)
		pos += 4 + int64(chunkComp)
	}
	if len(chunks) == 0 || sumRaw != int64(rawSize) {
		return nil, fmt.Errorf("mszp: chunk total %d != header rawSize %d", sumRaw, rawSize)
	}
	if size-pos > 4 {
		return nil, fmt.Errorf("mszp: %d unexpected trailing bytes", size-pos)
	}
	return &header{
		rawSize:   rawSize,
		blockSize: blockSize,
		chunks:    chunks,
	}, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	if strings.HasSuffix(strings.ToLower(base), ".mszp") && len(base) > 5 {
		return base[:len(base)-5]
	}
	return base + ".out"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseHeader(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "MSZIP",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           int64(h.rawSize),
		CompressedSize: size,
		Method:         "MSZIP",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	out, err := archiveutil.AllocOutput(int64(h.rawSize))
	if err != nil {
		return err
	}

	var prev []byte
	dstOff := 0
	for i, c := range h.chunks {
		comp, err := archiveutil.ReadSlice(r, size, c.dataOff, int64(c.compLen))
		if err != nil {
			return err
		}
		dec, err := inflateChunk(comp, c.rawLen, nil)
		if err != nil && len(prev) > 0 {
			dec, err = inflateChunk(comp, c.rawLen, prev)
		}
		if err != nil {
			return fmt.Errorf("mszp: chunk %d deflate failed: %w", i, err)
		}
		if len(dec) != c.rawLen {
			return fmt.Errorf("mszp: chunk %d size mismatch (got %d, want %d)", i, len(dec), c.rawLen)
		}
		copy(out[dstOff:dstOff+c.rawLen], dec)
		prev = out[dstOff : dstOff+c.rawLen]
		dstOff += c.rawLen
	}

	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(out)),
		CompressedSize: size,
		Method:         "MSZIP",
	}, bytes.NewReader(out))
}

func inflateChunk(comp []byte, want int, dict []byte) ([]byte, error) {
	var rc io.ReadCloser
	if len(dict) > 0 {
		rc = flate.NewReaderDict(bytes.NewReader(comp), dict)
	} else {
		rc = flate.NewReader(bytes.NewReader(comp))
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, int64(want)+1))
}
