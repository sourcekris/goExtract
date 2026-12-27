package asd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	signature01 = "ASD01\x1a"
	signature02 = "ASD02\x1a"
)

func init() {
	format.Register(&Format{})
}

// Format implements ASD Archiver (v0.1.x LZSS and v0.2.0 Adaptive Huffman) extraction.
type Format struct{}

func (f *Format) ID() string           { return "asd" }
func (f *Format) Name() string         { return "ASD Archiver" }
func (f *Format) Extensions() []string { return []string{"asd"} }
func (f *Format) Headerless() bool     { return false }

type fileEntry struct {
	name      string
	size      uint32
	crc       uint32
	time      uint32
	attribute uint16
}

type archiveHeader struct {
	version int
	files   []fileEntry
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 8 {
		return format.ProbeResult{}
	}
	hdr, _, err := readHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("ASD0%d", hdr.version),
	}
}

func readHeader(r io.ReaderAt, size int64) (*archiveHeader, int64, error) {
	if size < 8 {
		return nil, 0, fmt.Errorf("asd: archive too small (%d bytes)", size)
	}
	var sig [6]byte
	if _, err := r.ReadAt(sig[:], 0); err != nil {
		return nil, 0, fmt.Errorf("asd: read signature: %w", err)
	}

	var version int
	switch string(sig[:]) {
	case signature01:
		version = 1
	case signature02:
		version = 2
	default:
		return nil, 0, fmt.Errorf("asd: invalid signature %q", sig[:])
	}

	var off int64 = 6
	var lowBuf [2]byte
	if _, err := r.ReadAt(lowBuf[:], off); err != nil {
		return nil, 0, fmt.Errorf("asd: read file count: %w", err)
	}
	numFiles := uint32(binary.LittleEndian.Uint16(lowBuf[:]))
	off += 2

	if version == 2 {
		if off+1 > size {
			return nil, 0, fmt.Errorf("asd: truncated v2 file count")
		}
		var highBuf [1]byte
		if _, err := r.ReadAt(highBuf[:], off); err != nil {
			return nil, 0, fmt.Errorf("asd: read v2 count high byte: %w", err)
		}
		numFiles += uint32(highBuf[0]) * 0x10000
		off++
	}

	// Minimum per-file header size is 1 (nameLen) + 14 (size+crc+time+attr) = 15 bytes.
	if int64(numFiles)*15 > size-off {
		return nil, 0, fmt.Errorf("asd: file count %d exceeds archive bounds", numFiles)
	}

	files := make([]fileEntry, numFiles)
	var meta [14]byte
	for i := uint32(0); i < numFiles; i++ {
		if off+1 > size {
			return nil, 0, fmt.Errorf("asd: truncated entry %d name length", i)
		}
		var lenBuf [1]byte
		if _, err := r.ReadAt(lenBuf[:], off); err != nil {
			return nil, 0, fmt.Errorf("asd: read entry %d name length: %w", i, err)
		}
		nameLen := int64(lenBuf[0])
		off++

		if off+nameLen+14 > size {
			return nil, 0, fmt.Errorf("asd: truncated entry %d metadata", i)
		}
		nameBuf := make([]byte, nameLen)
		if _, err := r.ReadAt(nameBuf, off); err != nil {
			return nil, 0, fmt.Errorf("asd: read entry %d name: %w", i, err)
		}
		off += nameLen

		if _, err := r.ReadAt(meta[:], off); err != nil {
			return nil, 0, fmt.Errorf("asd: read entry %d metadata: %w", i, err)
		}
		off += 14

		files[i] = fileEntry{
			name:      string(nameBuf),
			size:      binary.LittleEndian.Uint32(meta[0:4]),
			crc:       binary.LittleEndian.Uint32(meta[4:8]),
			time:      binary.LittleEndian.Uint32(meta[8:12]),
			attribute: binary.LittleEndian.Uint16(meta[12:14]),
		}
	}

	return &archiveHeader{version: version, files: files}, off, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	hdr, _, err := readHeader(r, size)
	if err != nil {
		return nil, err
	}
	method := "LZSS (ASD01)"
	if hdr.version == 2 {
		method = "Adaptive Huffman (ASD02)"
	}

	out := make([]format.Entry, len(hdr.files))
	for i, fe := range hdr.files {
		out[i] = format.Entry{
			Name:           fe.name,
			Size:           int64(fe.size),
			CompressedSize: -1, // solid stream
			ModTime:        archtime.FromDOS(fe.time),
			Method:         method,
			CRC:            fe.crc,
			HasCRC:         true,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	hdr, dataOff, err := readHeader(r, size)
	if err != nil {
		return err
	}

	sr := io.NewSectionReader(r, dataOff, size-dataOff)
	disp := newSolidDispatcher(hdr, sink)
	defer disp.cleanup()

	if hdr.version == 2 {
		if err := decompressV2(sr, disp); err != nil {
			return err
		}
	} else {
		if err := decompressV1(sr, disp); err != nil {
			return err
		}
	}

	return disp.finish()
}

const memSpillThreshold = 16 << 20 // 16 MiB

// solidDispatcher splits a continuous solid decompressed byte stream into
// individual files, validates CRC-32 for each member, and forwards verified
// members to the EntrySink.
type solidDispatcher struct {
	hdr       *archiveHeader
	method    string
	sink      format.EntrySink
	fileIdx   int
	bytesRead uint32
	crc       uint32
	memBuf    bytes.Buffer
	tmpFile   *os.File
}

func newSolidDispatcher(hdr *archiveHeader, sink format.EntrySink) *solidDispatcher {
	method := "LZSS (ASD01)"
	if hdr.version == 2 {
		method = "Adaptive Huffman (ASD02)"
	}
	return &solidDispatcher{
		hdr:    hdr,
		method: method,
		sink:   sink,
	}
}

func (d *solidDispatcher) cleanup() {
	if d.tmpFile != nil {
		name := d.tmpFile.Name()
		_ = d.tmpFile.Close()
		_ = os.Remove(name)
		d.tmpFile = nil
	}
}

func (d *solidDispatcher) done() bool {
	return d.fileIdx >= len(d.hdr.files)
}

func (d *solidDispatcher) flushCompleted() error {
	for d.fileIdx < len(d.hdr.files) && d.bytesRead >= d.hdr.files[d.fileIdx].size {
		fe := d.hdr.files[d.fileIdx]
		if d.crc != fe.crc {
			return fmt.Errorf("asd: CRC mismatch for %q (expected %08X, got %08X)", fe.name, fe.crc, d.crc)
		}
		entry := format.Entry{
			Name:           fe.name,
			Size:           int64(fe.size),
			CompressedSize: -1,
			ModTime:        archtime.FromDOS(fe.time),
			Method:         d.method,
			CRC:            fe.crc,
			HasCRC:         true,
		}

		var werr error
		if d.tmpFile != nil {
			if _, err := d.tmpFile.Seek(0, io.SeekStart); err != nil {
				return err
			}
			werr = d.sink.WriteEntry(entry, d.tmpFile)
			d.cleanup()
		} else {
			werr = d.sink.WriteEntry(entry, bytes.NewReader(d.memBuf.Bytes()))
			d.memBuf.Reset()
		}
		if werr != nil {
			return werr
		}

		d.fileIdx++
		d.bytesRead = 0
		d.crc = 0
	}
	return nil
}

func (d *solidDispatcher) writeByte(b byte) error {
	if err := d.flushCompleted(); err != nil {
		return err
	}
	if d.fileIdx >= len(d.hdr.files) {
		return nil
	}

	const maxASDFileBytes uint32 = 256 << 20
	if d.hdr.files[d.fileIdx].size > maxASDFileBytes {
		return fmt.Errorf("asd: member %q exceeds safety limit (%d bytes)", d.hdr.files[d.fileIdx].name, maxASDFileBytes)
	}
	if d.tmpFile == nil && d.memBuf.Len() >= memSpillThreshold {
		tf, err := os.CreateTemp("", "goextract-asd-*")
		if err != nil {
			return err
		}
		if _, err := tf.Write(d.memBuf.Bytes()); err != nil {
			_ = tf.Close()
			_ = os.Remove(tf.Name())
			return err
		}
		d.memBuf.Reset()
		d.tmpFile = tf
	}

	if d.tmpFile != nil {
		if _, err := d.tmpFile.Write([]byte{b}); err != nil {
			return err
		}
	} else {
		d.memBuf.WriteByte(b)
	}

	d.crc = crc32.Update(d.crc, crc32.IEEETable, []byte{b})
	d.bytesRead++

	if d.bytesRead >= d.hdr.files[d.fileIdx].size {
		return d.flushCompleted()
	}
	return nil
}

func (d *solidDispatcher) finish() error {
	if err := d.flushCompleted(); err != nil {
		return err
	}
	if d.fileIdx < len(d.hdr.files) {
		fe := d.hdr.files[d.fileIdx]
		return fmt.Errorf("asd: truncated archive stream while decoding %q (got %d of %d bytes)", fe.name, d.bytesRead, fe.size)
	}
	return nil
}
