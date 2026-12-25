package testutil

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

// MemorySink captures extracted entries in memory for deterministic assertions.
type MemorySink struct {
	Files map[string][]byte
	Order []format.Entry
}

func NewMemorySink() *MemorySink {
	return &MemorySink{
		Files: make(map[string][]byte),
	}
}

func (m *MemorySink) WriteEntry(entry format.Entry, r io.Reader) error {
	var data []byte
	if r != nil && !entry.IsDir {
		var err error
		data, err = io.ReadAll(r)
		if err != nil {
			return err
		}
	}
	m.Files[entry.Name] = data
	m.Order = append(m.Order, entry)
	return nil
}

// DecodeGzipBase64 decodes the gzip+base64 test blobs used in sourcekris/uniextract defs.
func DecodeGzipBase64(t *testing.T, b64 string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("gzip open: %v", err)
	}
	defer gr.Close()
	out, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("gzip read: %v", err)
	}
	return out
}

// BuildTestPAK constructs a valid Quake PAK archive in memory.
func BuildTestPAK(files []struct {
	Name string
	Data []byte
}) []byte {
	var buf bytes.Buffer
	// Placeholder 12-byte header
	buf.Write(make([]byte, 12))

	type dirRec struct {
		name   string
		offset uint32
		size   uint32
	}
	recs := make([]dirRec, 0, len(files))
	for _, f := range files {
		off := uint32(buf.Len())
		buf.Write(f.Data)
		recs = append(recs, dirRec{name: f.Name, offset: off, size: uint32(len(f.Data))})
	}

	tableOff := uint32(buf.Len())
	for _, rec := range recs {
		var nameBuf [56]byte
		copy(nameBuf[:], rec.name)
		buf.Write(nameBuf[:])
		_ = binary.Write(&buf, binary.LittleEndian, rec.offset)
		_ = binary.Write(&buf, binary.LittleEndian, rec.size)
	}
	tableSize := uint32(len(recs) * 64)

	out := buf.Bytes()
	copy(out[0:4], "PACK")
	binary.LittleEndian.PutUint32(out[4:8], tableOff)
	binary.LittleEndian.PutUint32(out[8:12], tableSize)
	return out
}

// BuildTestFAR constructs a valid Maxis FAR archive in memory (version 1A, 1B, or 3).
func BuildTestFAR(version int32, use1B bool, files []struct {
	Name string
	Data []byte
}) []byte {
	var buf bytes.Buffer
	buf.WriteString("FAR!byAZ")
	_ = binary.Write(&buf, binary.LittleEndian, version)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // manifest offset placeholder

	offsets := make([]uint32, len(files))
	for i, f := range files {
		offsets[i] = uint32(buf.Len())
		buf.Write(f.Data)
	}

	manifestOff := uint32(buf.Len())
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(files)))
	for i, f := range files {
		sz := uint32(len(f.Data))
		_ = binary.Write(&buf, binary.LittleEndian, sz)
		_ = binary.Write(&buf, binary.LittleEndian, sz)
		_ = binary.Write(&buf, binary.LittleEndian, offsets[i])
		if version == 1 && use1B {
			_ = binary.Write(&buf, binary.LittleEndian, uint16(len(f.Name)))
		} else {
			_ = binary.Write(&buf, binary.LittleEndian, uint32(len(f.Name)))
		}
		buf.WriteString(f.Name)
	}

	out := buf.Bytes()
	binary.LittleEndian.PutUint32(out[12:16], manifestOff)
	return out
}

// BuildDOSMZStub returns a minimal 512-byte valid DOS MZ executable stub.
func BuildDOSMZStub() []byte {
	stub := make([]byte, 512)
	stub[0] = 'M'
	stub[1] = 'Z'
	// lastPageSize = 0 (full last page), pages = 1 => MZ image size = 512 bytes.
	binary.LittleEndian.PutUint16(stub[2:4], 0)
	binary.LittleEndian.PutUint16(stub[4:6], 1)
	return stub
}
