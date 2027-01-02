package format_test

import (
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

func TestDeriveStreamName(t *testing.T) {
	cases := []struct {
		orig     string
		exts     []string
		fallback string
		want     string
	}{
		{"", []string{".bz"}, "unpacked.bin", "unpacked.bin"},
		{".", []string{".bz"}, "unpacked.bin", "unpacked.bin"},
		{"dir/hello.txt.bz", []string{".bz"}, "unpacked.bin", "hello.txt"},
		{"hello.BZ", []string{".bz"}, "unpacked.bin", "hello"},
		{".bz", []string{".bz"}, "unpacked.bin", ".bz.out"},
		{"mystery.bin", []string{".bz"}, "unpacked.bin", "mystery.bin.out"},
		{"demo.rnc2", []string{".rnc1", ".rnc2", ".rnc"}, "output.bin", "demo"},
	}
	for _, tc := range cases {
		if got := format.DeriveStreamName(tc.orig, tc.exts, tc.fallback); got != tc.want {
			t.Errorf("DeriveStreamName(%q, %v, %q) = %q, want %q", tc.orig, tc.exts, tc.fallback, got, tc.want)
		}
	}
}

func TestDeriveImageName(t *testing.T) {
	cases := []struct {
		orig      string
		exts      []string
		targetExt string
		fallback  string
		want      string
	}{
		{"", []string{".dms"}, ".adf", "disk.adf", "disk.adf"},
		{"game.dms", []string{".dms"}, ".adf", "disk.adf", "game.adf"},
		{"mystery.bin", []string{".dms"}, ".adf", "disk.adf", "mystery.bin.adf"},
		{"mystery.bin", nil, ".ima", "disk.ima", "mystery.ima"},
		{"disk", nil, ".adf", "disk.adf", "disk.adf"},
	}
	for _, tc := range cases {
		if got := format.DeriveImageName(tc.orig, tc.exts, tc.targetExt, tc.fallback); got != tc.want {
			t.Errorf("DeriveImageName(%q, %v, %q, %q) = %q, want %q", tc.orig, tc.exts, tc.targetExt, tc.fallback, got, tc.want)
		}
	}
}

func TestDeriveUnpackedExeName(t *testing.T) {
	cases := []struct {
		orig string
		ext  string
		want string
	}{
		{"", ".exe", "unpacked.exe"},
		{"mystery.bin", ".exe", "mystery.unpacked.exe"},
		{"GAME.COM", ".com", "GAME.unpacked.com"},
		{".exe", ".exe", "unpacked.unpacked.exe"},
	}
	for _, tc := range cases {
		if got := format.DeriveUnpackedExeName(tc.orig, tc.ext); got != tc.want {
			t.Errorf("DeriveUnpackedExeName(%q, %q) = %q, want %q", tc.orig, tc.ext, got, tc.want)
		}
	}
}
