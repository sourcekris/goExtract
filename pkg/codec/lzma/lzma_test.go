package lzma_test

import (
	"bytes"
	"encoding/base64"
	"io"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/pkg/codec/lzma"
)

const (
	// Real official XZ Utils test vectors:
	eggLZMAAloneB64 = "XQAAgAD//////////wA2HondfUkfBRVVdr0T7LbJJQh3T6c2b6mEi8CEA/rp41ujaNbU09tmDPTxkKALJ///0ZuAAA=="
	xzPlainCRC64B64 = "/Td6WFoAAATm1rRGBMAUECEBFgAAAAAAAAAAAEEgRR8BAA9wbGFpbiB4eiBwYXlsb2FkAKwQDuQtKnyPAAEwELyTd+IftvN9AQAAAAAEWVo="
	xzCRC32B64      = "/Td6WFoAAAFpIt42BMAUECEBFgAAAAAAAAAAAEEgRR8BAA9wbGFpbiB4eiBwYXlsb2FkAHnBeE0AASwQ4c4ABJBCmQ0BAAAAAAFZWg=="
	xzSHA256B64     = "/Td6WFoAAArh+wyhBMAUECEBFgAAAAAAAAAAAEEgRR8BAA9wbGFpbiB4eiBwYXlsb2FkAGnY3Za0igMGLjhFgOV1KqesWEaDnaRX6Wxcimsw+wGRAAFIEEJgkQUYm0uaAQAAAAAKWVo="
	xzX86BCJB64     = "/Td6WFoAAATm1rRGBMGpAoQHBAAhARYAAAAAAFHjJYDgA4MBIV0AKqJYroA/82BEN+McCIoiFYu65D1mrVXg6nEtdmJO58ao/hVITXZ4LE5iu9faRep3iIah7Hy/V/hgg5ojxGN7Gma7PTzi7C2e0rJH+S03IsS9gxVWeFirrm/9lP8nDekSeSaAm9Z0nXoADBICaeKq4oeO9nQJ5y/kUm1P1jcwe4wZSL16Tzp7l9bcqvanqmS+u6yEjR7fMCGE4DCW/aMNm8Y+dL/JzlWQPdnojMyOsqc6o8IvEnVk8z+9XBKHi/J6iIrBrRdeyU7Ds/ONQ6FTvqYY4L6eEcZB7sLoL7vyFkMAentMNAr0kn8hvAgp5PsXGd9RjQBUu8bWlN2WwTNXm8DcCB3161995Ak0YMFNc9+kQ7GSEiqGJlej9Gu8GKiMdAAAAACODoEIRfLzXgABxQKEBwAAUz/En7HEZ/sCAAAAAARZWg=="
	xzDeltaB64      = "/Td6WFoAAATm1rRGBMEW2AQDAQMhARYAAAAAAFJjEWLgAlcADl0AAAIPVwJ1xcBfjkIesAAAAAC/aOEytE2s0QABMtgEAAAAtNEAvLHEZ/sCAAAAAARZWg=="
	xzMultiB64      = "/Td6WFoAAATm1rRGBMAUECEBFgAAAAAAAAAAAEEgRR8BAA9wbGFpbiB4eiBwYXlsb2FkAKwQDuQtKnyPAAEwELyTd+IftvN9AQAAAAAEWVr9N3pYWgAAAWki3jYEwBQQIQEWAAAAAAAAAAAAQSBFHwEAD3BsYWluIHh6IHBheWxvYWQAecF4TQABLBDhzgAEkEKZDQEAAAAAAVla"
)

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLZMA1DecodeAlone(t *testing.T) {
	want := strings.Repeat("lzma compressed egg data 1234567890 ", 25)
	got, err := lzma.DecodeAlone(bytes.NewReader(mustB64(t, eggLZMAAloneB64)), 1<<20)
	if err != nil {
		t.Fatalf("DecodeAlone error: %v", err)
	}
	if string(got) != want {
		t.Fatalf("DecodeAlone mismatch: got %d bytes, want %d bytes", len(got), len(want))
	}

	// Enforce maxOut bomb limit on EOPM-terminated stream.
	if _, err := lzma.DecodeAlone(bytes.NewReader(mustB64(t, eggLZMAAloneB64)), 32); err == nil {
		t.Fatalf("expected maxOut limit error, got nil")
	}
}

func TestXZChecksFiltersAndMultiStream(t *testing.T) {
	var wantX86 []byte
	for i := 0; i < 60; i++ {
		wantX86 = append(wantX86, 0x55, 0x89, 0xE5, 0xE8, byte(i*13), byte(i*3), 0x00, 0x00, 0xE9, 0xF0, 0xFF, 0xFF, 0xFF, 0x90, 0xC3)
	}
	wantDelta := make([]byte, 600)
	for i := range wantDelta {
		wantDelta[i] = byte(i * 7)
	}

	cases := []struct {
		name string
		b64  string
		want []byte
	}{
		{"CRC64", xzPlainCRC64B64, []byte("plain xz payload")},
		{"CRC32", xzCRC32B64, []byte("plain xz payload")},
		{"SHA256", xzSHA256B64, []byte("plain xz payload")},
		{"X86_BCJ", xzX86BCJB64, wantX86},
		{"Delta_Dist4", xzDeltaB64, wantDelta},
		{"Concatenated_MultiStream", xzMultiB64, []byte("plain xz payloadplain xz payload")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			xr, err := lzma.NewXZReader(bytes.NewReader(mustB64(t, tc.b64)))
			if err != nil {
				t.Fatalf("NewXZReader error: %v", err)
			}
			got, err := io.ReadAll(xr)
			if err != nil {
				t.Fatalf("ReadAll error: %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("decoded mismatch (got %dB, want %dB)", len(got), len(tc.want))
			}
		})
	}

	// Verify corrupted check bytes are rejected.
	bad := mustB64(t, xzPlainCRC64B64)
	bad[len(bad)-28] ^= 0xFF // flip a byte in CRC64 check
	xr, err := lzma.NewXZReader(bytes.NewReader(bad))
	if err == nil {
		if _, rerr := io.ReadAll(xr); rerr == nil {
			t.Fatalf("expected integrity check failure on corrupted XZ stream")
		}
	}
}
