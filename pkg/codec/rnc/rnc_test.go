package rnc

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/pkg/codec/crc16"
)

// BuildTestRNC2 constructs a valid RNC2-New compressed block decoding to "RNC2C2".
func buildTestRNC2() []byte {
	want := []byte("RNC2C2")
	// MSB bitstream:
	//   byte 0 (0x03 = 00_0_0_0_0_11): 2 init bits, 4x cmdLIT ('R','N','C','2'), first 2 bits of cmdMV2 (110)
	//   bytes 1..4: 'R','N','C','2'
	//   byte 5 (0x78 = 0_1111_0_00): final bit of cmdMV2, cmdCND (1111), more=0
	//   byte 6 (0x01): dist=2 (copies "C2")
	//   byte 7 (0x00): chunk terminator
	packed := []byte{0x03, 'R', 'N', 'C', '2', 0x78, 0x01, 0x00}
	out := make([]byte, 18+len(packed))
	copy(out[0:4], "RNC\x02")
	binary.BigEndian.PutUint32(out[4:8], uint32(len(want)))
	binary.BigEndian.PutUint32(out[8:12], uint32(len(packed)))
	binary.BigEndian.PutUint16(out[12:14], crc16.ChecksumARC(want))
	binary.BigEndian.PutUint16(out[14:16], crc16.ChecksumARC(packed))
	out[16] = 0
	out[17] = 1
	copy(out[18:], packed)
	return out
}

func TestRNCStoreAndMethod2(t *testing.T) {
	// RNC0 (Store) allowed inside RNCA, rejected standalone.
	store := append([]byte{'R', 'N', 'C', 0, 0, 0, 0, 5}, []byte("STORE")...)
	if _, err := ParseHeader(store, false); err == nil {
		t.Fatal("expected RNC0 rejected when allowStore=false")
	}
	hdr, err := ParseHeader(store, true)
	if err != nil || hdr.Version != VersionStore {
		t.Fatalf("ParseHeader(RNC0) = (%+v, %v)", hdr, err)
	}
	got, _, err := Decode(store, true)
	if err != nil || string(got) != "STORE" {
		t.Fatalf("Decode(RNC0) = (%q, %v)", got, err)
	}

	// RNC2 New round-trip.
	rnc2 := buildTestRNC2()
	hdr2, err := ParseHeader(rnc2, false)
	if err != nil || hdr2.Version != Version2New {
		t.Fatalf("ParseHeader(RNC2) = (%+v, %v)", hdr2, err)
	}
	got2, _, err := Decode(rnc2, false)
	if err != nil || !bytes.Equal(got2, []byte("RNC2C2")) {
		t.Fatalf("Decode(RNC2) = (%q, %v), want RNC2C2", got2, err)
	}

	// Corrupted raw CRC must fail Decode.
	badCRC := append([]byte{}, rnc2...)
	badCRC[12] ^= 0xff
	if _, _, err := Decode(badCRC, false); err == nil {
		t.Fatal("expected CRC error on corrupted RNC2 raw CRC")
	}
}
