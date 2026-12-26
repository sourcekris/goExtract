package far

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const magic = "FAR!byAZ"

func init() {
	format.Register(&Format{})
}

// Format implements Maxis / The Sims FAR (.far) archive extraction (v1A, v1B, v3).
type Format struct{}

func (f *Format) ID() string           { return "far" }
func (f *Format) Name() string         { return "Maxis FAR" }
func (f *Format) Extensions() []string { return []string{"far"} }
func (f *Format) Headerless() bool     { return false }

type farArchive struct {
	version string
	entries []farEntry
}

type farEntry struct {
	name             string
	decompressedSize int64
	compressedSize   int64
	offset           int64
}

func (e farEntry) isCompressed() bool {
	return e.compressedSize != e.decompressedSize
}

func (e farEntry) methodName() string {
	if e.isCompressed() {
		return "RefPack"
	}
	return "Store"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 20 {
		return format.ProbeResult{}
	}
	var hdr [16]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(hdr[:8], []byte(magic)) {
		return format.ProbeResult{}
	}
	arc, err := parseManifest(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    arc.version,
	}
}

func parseManifest(r io.ReaderAt, size int64) (*farArchive, error) {
	if size < 20 {
		return nil, fmt.Errorf("far: archive too small (%d bytes)", size)
	}
	var hdr [16]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, fmt.Errorf("far: read header: %w", err)
	}
	if !bytes.Equal(hdr[:8], []byte(magic)) {
		return nil, fmt.Errorf("far: invalid signature %q", hdr[:8])
	}

	version := int32(binary.LittleEndian.Uint32(hdr[8:12]))
	manifestOff := int64(binary.LittleEndian.Uint32(hdr[12:16]))
	if manifestOff < 16 || manifestOff+4 > size {
		return nil, fmt.Errorf("far: manifest offset %d out of bounds (file size %d)", manifestOff, size)
	}

	var countBuf [4]byte
	if _, err := r.ReadAt(countBuf[:], manifestOff); err != nil {
		return nil, fmt.Errorf("far: read entry count: %w", err)
	}
	numFiles := binary.LittleEndian.Uint32(countBuf[:])
	// Each entry requires at least 14 bytes (12 fixed + 2-byte length).
	if int64(numFiles)*14 > size-manifestOff-4 {
		return nil, fmt.Errorf("far: entry count %d exceeds archive bounds", numFiles)
	}

	pos := manifestOff + 4
	entries := make([]farEntry, 0, numFiles)
	detected1B := false

	for i := uint32(0); i < numFiles; i++ {
		if pos+14 > size {
			return nil, fmt.Errorf("far: truncated manifest entry %d", i)
		}
		var fixed [12]byte
		if _, err := r.ReadAt(fixed[:], pos); err != nil {
			return nil, fmt.Errorf("far: read manifest entry %d: %w", i, err)
		}
		dSize := int64(binary.LittleEndian.Uint32(fixed[0:4]))
		cSize := int64(binary.LittleEndian.Uint32(fixed[4:8]))
		fOff := int64(binary.LittleEndian.Uint32(fixed[8:12]))
		entryStart := pos
		pos += 12

		var fnLen int64
		if version == 1 && entryStart+16 <= size {
			var peek [4]byte
			if _, err := r.ReadAt(peek[:], pos); err != nil {
				return nil, fmt.Errorf("far: read filename length: %w", err)
			}
			hi16 := binary.LittleEndian.Uint16(peek[2:4])
			if hi16 > 0 {
				// Version 1B uses 2-byte filename length, so bytes +14..+15 hold ASCII name bytes.
				detected1B = true
				fnLen = int64(binary.LittleEndian.Uint16(peek[0:2]))
				pos += 2
			} else {
				fnLen = int64(binary.LittleEndian.Uint32(peek[0:4]))
				pos += 4
			}
		} else if version == 1 {
			var len16 [2]byte
			if _, err := r.ReadAt(len16[:], pos); err != nil {
				return nil, fmt.Errorf("far: read filename length: %w", err)
			}
			detected1B = true
			fnLen = int64(binary.LittleEndian.Uint16(len16[:]))
			pos += 2
		} else {
			if pos+4 > size {
				return nil, fmt.Errorf("far: truncated filename length in entry %d", i)
			}
			var len32 [4]byte
			if _, err := r.ReadAt(len32[:], pos); err != nil {
				return nil, fmt.Errorf("far: read filename length: %w", err)
			}
			fnLen = int64(binary.LittleEndian.Uint32(len32[:]))
			pos += 4
		}

		if fnLen <= 0 || pos+fnLen > size {
			return nil, fmt.Errorf("far: invalid filename length %d in entry %d", fnLen, i)
		}
		nameBuf := make([]byte, fnLen)
		if _, err := r.ReadAt(nameBuf, pos); err != nil {
			return nil, fmt.Errorf("far: read filename: %w", err)
		}
		pos += fnLen

		if fOff < 0 || fOff+cSize > size {
			return nil, fmt.Errorf("far: entry %q payload [%d..%d] out of bounds", string(nameBuf), fOff, fOff+cSize)
		}
		entries = append(entries, farEntry{
			name:             string(nameBuf),
			decompressedSize: dSize,
			compressedSize:   cSize,
			offset:           fOff,
		})
	}

	verStr := fmt.Sprintf("v%d", version)
	if version == 1 {
		if detected1B {
			verStr = "1B"
		} else {
			verStr = "1A"
		}
	} else if version == 3 {
		verStr = "3"
	}

	return &farArchive{version: verStr, entries: entries}, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseManifest(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(arc.entries))
	for i, it := range arc.entries {
		out[i] = format.Entry{
			Name:           it.name,
			Size:           it.decompressedSize,
			CompressedSize: it.compressedSize,
			Method:         it.methodName(),
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arc, err := parseManifest(r, size)
	if err != nil {
		return err
	}
	for _, it := range arc.entries {
		if it.isCompressed() {
			return fmt.Errorf("far: compressed RefPack entry %q (%d -> %d bytes) is not supported", it.name, it.compressedSize, it.decompressedSize)
		}
		if _, err := archiveutil.CheckOutputSize(it.decompressedSize, 0); err != nil {
			return fmt.Errorf("far: %q: %w", it.name, err)
		}
		sr := io.NewSectionReader(r, it.offset, it.compressedSize)
		entry := format.Entry{
			Name:           it.name,
			Size:           it.decompressedSize,
			CompressedSize: it.compressedSize,
			Method:         "Store",
		}
		if err := sink.WriteEntry(entry, sr); err != nil {
			return err
		}
	}
	return nil
}
