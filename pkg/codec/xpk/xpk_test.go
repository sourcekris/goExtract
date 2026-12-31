package xpk

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"testing"
)

func buildTestXPK(fourcc string, raw []byte, chunkType byte, payload []byte, flags byte) []byte {
	var chHdr [8]byte
	chHdr[0] = chunkType
	var t0, t1 byte
	for i, v := range payload {
		if (i & 1) == 0 {
			t0 ^= v
		} else {
			t1 ^= v
		}
	}
	binary.BigEndian.PutUint16(chHdr[2:4], (uint16(t0)<<8)|uint16(t1))
	binary.BigEndian.PutUint16(chHdr[4:6], uint16(len(payload)))
	binary.BigEndian.PutUint16(chHdr[6:8], uint16(len(raw)))
	var hx byte
	for i := 0; i < 8; i++ {
		if i != 1 {
			hx ^= chHdr[i]
		}
	}
	chHdr[1] = hx

	padLen := ((len(payload) + 3) &^ 3) - len(payload)
	var eofHdr [8]byte
	eofHdr[0] = 15
	eofHdr[1] = 15

	bodyLen := len(chHdr) + len(payload) + padLen + len(eofHdr)
	packedSize := uint32(36 - 8 + bodyLen)

	var hdr [36]byte
	copy(hdr[0:4], "XPKF")
	binary.BigEndian.PutUint32(hdr[4:8], packedSize)
	copy(hdr[8:12], fourcc)
	binary.BigEndian.PutUint32(hdr[12:16], uint32(len(raw)))
	initLen := len(raw)
	if initLen > 16 {
		initLen = 16
	}
	copy(hdr[16:16+initLen], raw[:initLen])
	hdr[32] = flags
	var gx byte
	for i := 0; i < 36; i++ {
		if i != 33 {
			gx ^= hdr[i]
		}
	}
	hdr[33] = gx

	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(chHdr[:])
	out.Write(payload)
	out.Write(make([]byte, padLen))
	out.Write(eofHdr[:])
	return out.Bytes()
}

func TestXPKContainerAndSubCodecs(t *testing.T) {
	raw := []byte("HELLO WORLD!!!! AAAABBBBCCCC1234567890")

	// NONE (compressed chunk type 1)
	noneStream := buildTestXPK("NONE", raw, 1, raw, 0)
	got, hdr, consumed, err := Decode(noneStream)
	if err != nil {
		t.Fatalf("Decode(NONE) error: %v", err)
	}
	if hdr.Type != "NONE" || consumed != len(noneStream) || !bytes.Equal(got, raw) {
		t.Fatalf("Decode(NONE) mismatch: hdr=%+v consumed=%d got=%q", hdr, consumed, got)
	}

	// DLTA
	delta := make([]byte, len(raw))
	var prev byte
	for i, b := range raw {
		delta[i] = b - prev
		prev = b
	}
	dltaStream := buildTestXPK("DLTA", raw, 1, delta, 0)
	got, _, _, err = Decode(dltaStream)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("Decode(DLTA) = (%q, %v), want %q", got, err, raw)
	}

	// RLEN: literal run of 4 bytes ("ABCD") + repeat of 5 'Z's (256-5=251)
	rlenRaw := []byte("ABCDZZZZZ")
	rlenChunk := []byte{4, 'A', 'B', 'C', 'D', 251, 'Z'}
	got, _, _, err = Decode(buildTestXPK("RLEN", rlenRaw, 1, rlenChunk, 0))
	if err != nil || !bytes.Equal(got, rlenRaw) {
		t.Fatalf("Decode(RLEN) = (%q, %v), want %q", got, err, rlenRaw)
	}

	// CBR0: literal 3+1=4 ("ABCD") + repeat 257-252=5 ('Z')
	cbrChunk := []byte{3, 'A', 'B', 'C', 'D', 252, 'Z'}
	got, _, _, err = Decode(buildTestXPK("CBR0", rlenRaw, 1, cbrChunk, 0))
	if err != nil || !bytes.Equal(got, rlenRaw) {
		t.Fatalf("Decode(CBR0) = (%q, %v), want %q", got, err, rlenRaw)
	}

	// GZIP (zlib)
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	got, _, _, err = Decode(buildTestXPK("GZIP", raw, 1, zb.Bytes(), 0))
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("Decode(GZIP) = (%q, %v), want %q", got, err, raw)
	}

	// CYB2 wrapping NONE
	cybChunk := append([]byte("NONE\x00\x00\x00\x00\x00\x00"), raw...)
	got, _, _, err = Decode(buildTestXPK("CYB2", raw, 1, cybChunk, 0))
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("Decode(CYB2) = (%q, %v), want %q", got, err, raw)
	}
}

func TestXPKErrors(t *testing.T) {
	raw := []byte("TESTDATA12345678")
	valid := buildTestXPK("NONE", raw, 1, raw, 0)

	// Bad header XOR checksum.
	badHdr := append([]byte(nil), valid...)
	badHdr[33] ^= 0xff
	if _, err := ParseHeader(badHdr); err == nil {
		t.Fatal("expected header checksum error")
	}

	// Bad chunk data XOR checksum.
	badChunk := append([]byte(nil), valid...)
	badChunk[44] ^= 0x01
	if _, _, _, err := Decode(badChunk); err == nil {
		t.Fatal("expected chunk data checksum error")
	}

	// Encrypted flag rejected cleanly by Decode, accepted by ParseHeader.
	enc := buildTestXPK("IDEA", raw, 1, raw, 2)
	h, err := ParseHeader(enc)
	if err != nil || !h.Encrypted || h.Type != "IDEA" {
		t.Fatalf("ParseHeader(encrypted) = (%+v, %v)", h, err)
	}
	if _, _, _, err := Decode(enc); err == nil {
		t.Fatal("expected error decoding encrypted XPK")
	}

	// ParseHeaderReader matches ParseHeader.
	hr, err := ParseHeaderReader(bytes.NewReader(valid), int64(len(valid)))
	if err != nil || hr.Type != "NONE" || hr.RawSize != uint32(len(raw)) {
		t.Fatalf("ParseHeaderReader = (%+v, %v)", hr, err)
	}
}
