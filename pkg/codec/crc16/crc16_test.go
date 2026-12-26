package crc16

import "testing"

func TestStandardCheckVectors(t *testing.T) {
	check := []byte("123456789")

	if got := ChecksumXMODEM(check); got != 0x31C3 {
		t.Errorf("ChecksumXMODEM(%q) = 0x%04X, want 0x31C3", check, got)
	}
	if got := ChecksumIBM3740(check); got != 0x29B1 {
		t.Errorf("ChecksumIBM3740(%q) = 0x%04X, want 0x29B1", check, got)
	}
	if got := ChecksumARC(check); got != 0xBB3D {
		t.Errorf("ChecksumARC(%q) = 0x%04X, want 0xBB3D", check, got)
	}

	// Verify incremental streaming updates match one-shot checksums.
	cX := UpdateXMODEM(0, check[:4])
	cX = UpdateXMODEM(cX, check[4:])
	if cX != 0x31C3 {
		t.Errorf("streaming XMODEM = 0x%04X, want 0x31C3", cX)
	}

	cA := UpdateARC(0, check[:4])
	cA = UpdateARC(cA, check[4:])
	if cA != 0xBB3D {
		t.Errorf("streaming ARC = 0x%04X, want 0xBB3D", cA)
	}

	// Sum16 check: '1'..'9' = 49..57, sum = 477 (0x01DD).
	if got := Sum16(check); got != 477 {
		t.Errorf("Sum16(%q) = %d, want 477", check, got)
	}
}
