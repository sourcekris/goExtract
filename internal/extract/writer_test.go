package extract

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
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
		{raw: "CON", wantRel: "_CON"},
		{raw: "sub/aux.txt", wantRel: filepath.Join("sub", "_aux.txt")},
		{raw: "COM1.log", wantRel: "_COM1.log"},
		{raw: "lpt9", wantRel: "_lpt9"},
		{raw: "CONSOLE.txt", wantRel: "CONSOLE.txt"},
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
		"...",
		"   ",
		"",
		".",
		"/",
		"bad\x00name.txt",
		"file.txt:ads",
		"dir:ads/file.txt",
	}

	for _, raw := range unsafeCases {
		got, err := SanitizePath(dest, raw, false)
		if !errors.Is(err, ErrPathTraversal) {
			t.Errorf("SanitizePath(%q) = (%q, %v), want ErrPathTraversal", raw, got, err)
		}
	}
}

type failingReader struct {
	prefix []byte
	sent   bool
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		n := copy(p, f.prefix)
		return n, nil
	}
	return 0, errors.New("simulated mid-stream decode error")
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

	// With overwrite, a mid-stream failure must preserve the existing file untouched and clean up temp files.
	owSink, err := NewSafeSink(format.ExtractOptions{DestDir: dest, Overwrite: true, Quiet: true}, &logBuf)
	if err != nil {
		t.Fatal(err)
	}
	if err := owSink.WriteEntry(format.Entry{Name: "a.txt"}, &failingReader{prefix: []byte("partial")}); err == nil {
		t.Fatalf("expected error from mid-stream failing reader")
	}
	got, err = os.ReadFile(filepath.Join(dest, "a.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "first" {
		t.Fatalf("mid-stream overwrite failure clobbered existing file: got %q, want 'first'", string(got))
	}
	entries, err := os.ReadDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	for _, de := range entries {
		if strings.HasPrefix(de.Name(), ".goextract-") {
			t.Fatalf("leftover temp file %q after failed write", de.Name())
		}
	}

	// With overwrite and clean reader, file is replaced atomically.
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

func TestSafeSinkRejectsSymlinkTraversal(t *testing.T) {
	dest := t.TempDir()
	outside := t.TempDir()

	linkPath := filepath.Join(dest, "sub")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Skipf("symlink creation unavailable in current environment: %v", err)
	}

	var logBuf bytes.Buffer
	sink, err := NewSafeSink(format.ExtractOptions{DestDir: dest, Overwrite: true, Quiet: true}, &logBuf)
	if err != nil {
		t.Fatal(err)
	}
	err = sink.WriteEntry(format.Entry{Name: "sub/escaped.txt"}, bytes.NewReader([]byte("nope")))
	if !errors.Is(err, ErrPathTraversal) {
		t.Fatalf("expected ErrPathTraversal for symlink traversal, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(outside, "escaped.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("file was written outside destDir through symlink")
	}
}
