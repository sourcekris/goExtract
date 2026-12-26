package rarc

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestRARCExtractTree(t *testing.T) {
	// String table: "root\0sub\0.\0..\0model.bmd\0"
	var strTab bytes.Buffer
	addStr := func(s string) uint16 {
		off := uint16(strTab.Len())
		strTab.WriteString(s)
		strTab.WriteByte(0)
		return off
	}
	offRoot := addStr("root")
	offSub := addStr("sub")
	offDot := addStr(".")
	offDotDot := addStr("..")
	offModel := addStr("model.bmd")
	strBytes := strTab.Bytes()

	fileData := []byte("J3D2bmd3-TEST-PAYLOAD")

	// 2 directory nodes: 0 = ROOT (1 entry: sub), 1 = SUB (3 entries: model.bmd, ., ..)
	var nodes bytes.Buffer
	writeNode := func(tag string, nameOff uint32, count uint16, first uint32) {
		nodes.WriteString(tag)
		_ = binary.Write(&nodes, binary.BigEndian, nameOff)
		_ = binary.Write(&nodes, binary.BigEndian, uint16(0)) // hash
		_ = binary.Write(&nodes, binary.BigEndian, count)
		_ = binary.Write(&nodes, binary.BigEndian, first)
	}
	writeNode("ROOT", uint32(offRoot), 1, 0)
	writeNode("SUB ", uint32(offSub), 3, 1)

	var files bytes.Buffer
	writeFile := func(id uint16, attr byte, nameOff uint16, dataOrNode, sz uint32) {
		_ = binary.Write(&files, binary.BigEndian, id)
		_ = binary.Write(&files, binary.BigEndian, uint16(0)) // hash
		files.WriteByte(attr)
		files.WriteByte(0)
		_ = binary.Write(&files, binary.BigEndian, nameOff)
		_ = binary.Write(&files, binary.BigEndian, dataOrNode)
		_ = binary.Write(&files, binary.BigEndian, sz)
		_ = binary.Write(&files, binary.BigEndian, uint32(0))
	}
	writeFile(0xFFFF, 0x02, offSub, 1, 0x10)
	writeFile(0, 0x11, offModel, 0, uint32(len(fileData)))
	writeFile(0xFFFF, 0x02, offDot, 1, 0x10)
	writeFile(0xFFFF, 0x02, offDotDot, 0, 0x10)

	nodesOffRel := uint32(0x20)
	filesOffRel := nodesOffRel + uint32(nodes.Len())
	strOffRel := filesOffRel + uint32(files.Len())
	dataOffRel := strOffRel + uint32(len(strBytes))
	totalSize := 0x20 + dataOffRel + uint32(len(fileData))

	var hdr [rarcHeaderSize]byte
	copy(hdr[0:4], "RARC")
	binary.BigEndian.PutUint32(hdr[4:8], totalSize)
	binary.BigEndian.PutUint32(hdr[8:12], 0x20)
	binary.BigEndian.PutUint32(hdr[12:16], dataOffRel)
	binary.BigEndian.PutUint32(hdr[16:20], uint32(len(fileData)))
	binary.BigEndian.PutUint32(hdr[32:36], 2)
	binary.BigEndian.PutUint32(hdr[36:40], nodesOffRel)
	binary.BigEndian.PutUint32(hdr[40:44], 4)
	binary.BigEndian.PutUint32(hdr[44:48], filesOffRel)
	binary.BigEndian.PutUint32(hdr[48:52], uint32(len(strBytes)))
	binary.BigEndian.PutUint32(hdr[52:56], strOffRel)

	var arc bytes.Buffer
	arc.Write(hdr[:])
	arc.Write(nodes.Bytes())
	arc.Write(files.Bytes())
	arc.Write(strBytes)
	arc.Write(fileData)
	raw := arc.Bytes()

	f := &Format{}
	if pr := f.Probe(bytes.NewReader(raw), int64(len(raw))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = (%d, %v), want 2", len(entries), err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.Files["sub/model.bmd"], fileData) {
		t.Fatalf("sub/model.bmd mismatch")
	}
}
