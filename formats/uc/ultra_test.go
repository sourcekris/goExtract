package uc

import (
	"bytes"
	"testing"
)

func TestSupermasterInit(t *testing.T) {
	sm, err := getSupermaster()
	if err != nil {
		t.Fatalf("getSupermaster() failed: %v", err)
	}
	if len(sm) != 49152 {
		t.Fatalf("supermaster len = %d, want 49152", len(sm))
	}
	cs := newUCCsum()
	cs.update(sm)
	if cs.sum() != 0x1E55 {
		t.Fatalf("supermaster csum = %04X, want 1E55", cs.sum())
	}
}

func TestUCCsumChunkSplitting(t *testing.T) {
	data := []byte("UltraCompressor II checksum test with odd length!")
	whole := newUCCsum()
	whole.update(data)

	// Split at odd and even boundaries; must yield identical 16-bit checksum.
	split := newUCCsum()
	for _, chunk := range [][]byte{data[:1], data[1:4], data[4:11], data[11:12], data[12:]} {
		split.update(chunk)
	}
	if whole.sum() != split.sum() {
		t.Fatalf("split csum = %04X, want %04X", split.sum(), whole.sum())
	}
}

func TestDeltaRoundTrip(t *testing.T) {
	orig := []byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
	for delta := byte(1); delta <= 8; delta++ {
		enc := append([]byte(nil), orig...)
		encState := newDeltaState(delta)
		encState.apply(enc)

		dec := make([]byte, len(orig))
		decState := newDeltaState(delta)
		decState.revert(dec, enc)

		if !bytes.Equal(dec, orig) {
			t.Fatalf("delta %d round-trip mismatch: got %q, want %q", delta, dec, orig)
		}
	}
}

func TestAssembleDOSNameAndCP850(t *testing.T) {
	var raw [11]byte
	copy(raw[:], "README  TXT")
	if got := assembleDOSName(raw); got != "readme.txt" {
		t.Fatalf("assembleDOSName = %q, want readme.txt", got)
	}

	var noExt [11]byte
	copy(noExt[:], "0\x00      \x00  ")
	if got := assembleDOSName(noExt); got != "0" {
		t.Fatalf("assembleDOSName(0) = %q, want 0", got)
	}

	// CP850 byte 0x82 = 'é', 0x8E = 'Ä' -> lowercase 'ä'
	if got := decodeCP850([]byte{0x8e, 0x82}, true); got != "äé" {
		t.Fatalf("decodeCP850 lower = %q, want äé", got)
	}
	if got := decodeCP850([]byte{0x8e, 0x82}, false); got != "Äé" {
		t.Fatalf("decodeCP850 keep = %q, want Äé", got)
	}
}
