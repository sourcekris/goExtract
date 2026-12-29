package siva

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"testing"
	"time"

	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	if e.IsDir {
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

type sivaTestItem struct {
	name    string
	data    []byte
	deleted bool
}

func appendSivaBlock(arc *bytes.Buffer, items []sivaTestItem) {
	var blk bytes.Buffer
	type meta struct {
		name    string
		off     uint64
		size    uint64
		crc     uint32
		deleted bool
	}
	var metas []meta
	for _, it := range items {
		off := uint64(blk.Len())
		if !it.deleted {
			blk.Write(it.data)
		}
		metas = append(metas, meta{
			name:    it.name,
			off:     off,
			size:    uint64(len(it.data)),
			crc:     crc32.ChecksumIEEE(it.data),
			deleted: it.deleted,
		})
	}

	var idx bytes.Buffer
	idx.WriteString(indexSignature)
	idx.WriteByte(indexVersion)
	now := time.Date(2025, 2, 3, 4, 5, 6, 0, time.UTC).UnixNano()
	for _, m := range metas {
		_ = binary.Write(&idx, binary.BigEndian, uint32(len(m.name)))
		idx.WriteString(m.name)
		_ = binary.Write(&idx, binary.BigEndian, uint32(0o644))
		_ = binary.Write(&idx, binary.BigEndian, now)
		_ = binary.Write(&idx, binary.BigEndian, m.off)
		_ = binary.Write(&idx, binary.BigEndian, m.size)
		_ = binary.Write(&idx, binary.BigEndian, m.crc)
		var flags uint32
		if m.deleted {
			flags = flagDeleted
		}
		_ = binary.Write(&idx, binary.BigEndian, flags)
	}
	idxCRC := crc32.ChecksumIEEE(idx.Bytes())
	indexSize := uint64(idx.Len() + footerSize)
	blockSize := uint64(blk.Len()) + indexSize

	blk.Write(idx.Bytes())
	_ = binary.Write(&blk, binary.BigEndian, uint32(len(metas)))
	_ = binary.Write(&blk, binary.BigEndian, indexSize)
	_ = binary.Write(&blk, binary.BigEndian, blockSize)
	_ = binary.Write(&blk, binary.BigEndian, idxCRC)

	arc.Write(blk.Bytes())
}

func TestSivaMultiBlockOverrideAndDelete(t *testing.T) {
	var arc bytes.Buffer
	appendSivaBlock(&arc, []sivaTestItem{
		{name: "hello.txt", data: []byte("v1 hello\n")},
		{name: "obsolete.txt", data: []byte("to be deleted\n")},
		{name: "sub/deep.txt", data: []byte("nested siva file\n")},
	})
	appendSivaBlock(&arc, []sivaTestItem{
		{name: "hello.txt", data: []byte("v2 updated hello!\n")},
		{name: "obsolete.txt", deleted: true},
	})
	raw := arc.Bytes()

	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("List len = %d, want 2 (obsolete.txt deleted)", len(entries))
	}
	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.files["hello.txt"]) != "v2 updated hello!\n" {
		t.Errorf("hello.txt = %q", sink.files["hello.txt"])
	}
	if string(sink.files["sub/deep.txt"]) != "nested siva file\n" {
		t.Errorf("sub/deep.txt = %q", sink.files["sub/deep.txt"])
	}
	if _, exists := sink.files["obsolete.txt"]; exists {
		t.Errorf("deleted file should not be extracted")
	}
}
