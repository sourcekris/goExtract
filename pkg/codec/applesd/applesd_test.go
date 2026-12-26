package applesd

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func TestParseAppleSingleAndDouble(t *testing.T) {
	// Little-endian AppleSingle v1 with Pascal real name + unknown-date sentinel + data fork.
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, MagicSingleLE)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x00010000)) // v1
	out.Write(make([]byte, 16))
	_ = binary.Write(&out, binary.LittleEndian, uint16(3))

	nameData := append([]byte{5}, []byte("hello")...) // Pascal-prefixed
	datesData := make([]byte, 8)
	binary.BigEndian.PutUint32(datesData[4:8], 0x80000000) // unknown sentinel
	forkData := []byte("PAYLOAD")

	off := uint32(26 + 3*12)
	writeDesc := func(id uint32, d []byte) {
		_ = binary.Write(&out, binary.LittleEndian, id)
		_ = binary.Write(&out, binary.LittleEndian, off)
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(d)))
		off += uint32(len(d))
	}
	writeDesc(EntryRealName, nameData)
	writeDesc(EntryDates, datesData)
	writeDesc(EntryDataFork, forkData)
	out.Write(nameData)
	out.Write(datesData)
	out.Write(forkData)

	raw := out.Bytes()
	c, err := Parse(bytes.NewReader(raw), int64(len(raw)), MagicSingleBE, MagicSingleLE, "test")
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if c.Version != "v1" || c.Name != "hello" || !c.ModTime.IsZero() {
		t.Fatalf("unexpected container metadata: %+v", c)
	}
	if c.DataFork == nil || c.DataFork.Length != 7 {
		t.Fatalf("unexpected data fork: %+v", c.DataFork)
	}

	// Valid positive timestamp on big-endian AppleDouble v2.
	var out2 bytes.Buffer
	_ = binary.Write(&out2, binary.BigEndian, MagicDoubleBE)
	_ = binary.Write(&out2, binary.BigEndian, uint32(0x00020000))
	out2.Write(make([]byte, 16))
	_ = binary.Write(&out2, binary.BigEndian, uint16(2))
	d2 := make([]byte, 8)
	binary.BigEndian.PutUint32(d2[4:8], 86400) // 2000-01-02
	comment := []byte("note")
	o2 := uint32(26 + 24)
	_ = binary.Write(&out2, binary.BigEndian, EntryDates)
	_ = binary.Write(&out2, binary.BigEndian, o2)
	_ = binary.Write(&out2, binary.BigEndian, uint32(8))
	o2 += 8
	_ = binary.Write(&out2, binary.BigEndian, EntryComment)
	_ = binary.Write(&out2, binary.BigEndian, o2)
	_ = binary.Write(&out2, binary.BigEndian, uint32(len(comment)))
	out2.Write(d2)
	out2.Write(comment)

	raw2 := out2.Bytes()
	c2, err := Parse(bytes.NewReader(raw2), int64(len(raw2)), MagicDoubleBE, MagicDoubleLE, "test")
	if err != nil {
		t.Fatalf("Parse v2 error: %v", err)
	}
	if want := time.Date(2000, 1, 2, 0, 0, 0, 0, time.UTC); !c2.ModTime.Equal(want) {
		t.Fatalf("ModTime = %v, want %v", c2.ModTime, want)
	}
	if c2.Comment == nil || c2.Comment.Length != 4 {
		t.Fatalf("unexpected comment fork: %+v", c2.Comment)
	}
}
