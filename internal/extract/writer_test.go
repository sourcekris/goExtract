package extract

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

func TestSanitizePath(t *testing.T) {
	dest := t.TempDir()

	validCases := []struct {
		raw     string
		flatten bool
		wantRel string
	}{
		{raw: "hello.txt", wantRel: "hello.txt"},
		{raw: `sub\dir\file.bin`, wantRel: filepath.Join("sub", "dir", "file.bin")},
		{raw: "sub/dir/file.bin", flatten: true, wantRel: "file.bin"},
		{raw: "/leading/slash.txt", wantRel: filepath.Join("leading", "slash.txt")},
		{raw: `C:\DOS\AUTOEXEC.BAT`, wantRel: filepath.Join("DOS", "AUTOEXEC.BAT")},
		{raw: "./nested/./file.txt", wantRel: filepath.Join("nested", "file.txt")},
	}

	for _, tc := range validCases {
		got, err := SanitizePath(dest, tc.raw, tc.flatten)
		if err != nil {
			t.Errorf("SanitizePath(%q, flatten=%v) unexpected error: %v", tc.raw, tc.flatten, err)
			continue
		}
		want := filepath.Join(dest, tc.wantRel)
		if got != want {
			t.Errorf("SanitizePath(%q, flatten=%v) = %q, want %q", tc.raw, tc.flatten, got, want)
		}
	}

	unsafeCases := []string{
		"../evil.txt",
		"../../etc/passwd",
		`..\evil.txt`,
		`sub\..\..\evil.txt`,
		"a/b/../../../escape",
		"..",
		"",
		".",
		"/",
		"bad\x00name.txt",
	}

	for _, raw := range unsafeCases {
		got, err := SanitizePath(dest, raw, false)
		if !errors.Is(err, ErrPathTraversal) {
			t.Errorf("SanitizePath(%q) = (%q, %v), want ErrPathTraversal", raw, got, err)
		}
	}
}

func TestSafeSinkOverwriteAndTestOnly(t *testing.T) {
	dest := t.TempDir()
	var logBuf bytes.Buffer

	// TestOnly must not create files.
	testSink, err := NewSafeSink(format.ExtractOptions{
		DestDir:  dest,
		TestOnly: true,
		Verbose:  true,
	}, &logBuf)
	if err != nil {
		t.Fatal(err)
	}
	if err := testSink.WriteEntry(format.Entry{Name: "a.txt"}, bytes.NewReader([]byte("hello"))); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "a.txt")); !os.IsNotExist(err) {
		t.Fatalf("TestOnly unexpectedly wrote file to disk")
	}
	if testSink.Result.Extracted != 1 || testSink.Result.Bytes != 5 {
		t.Fatalf("unexpected test result: %+v", testSink.Result)
	}

	// Normal extract writes file.
	sink, err := NewSafeSink(format.ExtractOptions{DestDir: dest, Quiet: true}, &logBuf)
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.WriteEntry(format.Entry{Name: "a.txt"}, bytes.NewReader([]byte("first"))); err != nil {
		t.Fatal(err)
	}

	// Without overwrite, second write is skipped.
	if err := sink.WriteEntry(format.Entry{Name: "a.txt"}, bytes.NewReader([]byte("second"))); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "a.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "first" || sink.Result.Skipped != 1 {
		t.Fatalf("expected skip preserving 'first', got %q (skipped=%d)", string(got), sink.Result.Skipped)
	}

	// With overwrite, file is replaced.
	owSink, err := NewSafeSink(format.ExtractOptions{DestDir: dest, Overwrite: true, Quiet: true}, &logBuf)
	if err != nil {
		t.Fatal(err)
	}
	if err := owSink.WriteEntry(format.Entry{Name: "a.txt"}, bytes.NewReader([]byte("second"))); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(filepath.Join(dest, "a.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "second" {
		t.Fatalf("expected overwrite to 'second', got %q", string(got))
	}
}
