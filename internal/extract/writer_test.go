package extract

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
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
		{raw: "CONIN$", wantRel: "_CONIN$"},
		{raw: "CONOUT$", wantRel: "_CONOUT$"},
		{raw: "CONSOLE.txt", wantRel: "CONSOLE.txt"},
		{raw: "file.txt.", wantRel: "file.txt"},
		{raw: "sub /file.txt ", wantRel: filepath.Join("sub", "file.txt")},
		{raw: "CON .", wantRel: "_CON"},
		{raw: "c1csi\u009b31mred.txt", wantRel: "c1csi_31mred.txt"},
		{raw: "c1nel\u0085line.txt", wantRel: "c1nel_line.txt"},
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
		"ansi\x1b[31mred.txt",
		"crlf\r\nfake.txt",
		"tab\tname.txt",
		"del\x7fname.txt",
		"bidi\u202egnp.exe",
		"bidi\u2066iso.txt",
		"file.txt:ads",
		"dir:ads/file.txt",
	}

	for _, raw := range unsafeCases {
		got, err := SanitizePath(dest, raw, false)
		if !errors.Is(err, ErrPathTraversal) {
			t.Errorf("SanitizePath(%q) = (%q, %v), want ErrPathTraversal", raw, got, err)
		}
	}

	if runtime.GOOS == "windows" {
		winCases := []struct {
			raw     string
			wantRel string
		}{
			{"Compact Pro 1.51/What's New?", filepath.Join("Compact Pro 1.51", "What's New_")},
			{"GIFCnv 2.2.9->2.2.10.cpt", "GIFCnv 2.2.9-_2.2.10.cpt"},
			{`a<b>c"d|e*f?g.txt`, "a_b_c_d_e_f_g.txt"},
		}
		for _, tc := range winCases {
			got, err := SanitizePath(dest, tc.raw, false)
			if err != nil {
				t.Errorf("SanitizePath(%q) unexpected error: %v", tc.raw, err)
				continue
			}
			want := filepath.Join(dest, tc.wantRel)
			if got != want {
				t.Errorf("SanitizePath(%q) = %q, want %q", tc.raw, got, want)
			}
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
	defer sink.Close()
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
	defer owSink.Close()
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
	defer sink.Close()
	err = sink.WriteEntry(format.Entry{Name: "sub/escaped.txt"}, bytes.NewReader([]byte("nope")))
	if !errors.Is(err, ErrPathTraversal) {
		t.Fatalf("expected ErrPathTraversal for symlink traversal, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(outside, "escaped.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("file was written outside destDir through symlink")
	}
}

func TestSafeSinkExtractionLimitsAndDisplaySanitization(t *testing.T) {
	if got := SafeDisplayName("\x1b]0;pwn\x07ok\r\n"); got != "?]0;pwn?ok??" {
		t.Fatalf("SafeDisplayName = %q", got)
	}
	if got := SafeDisplayName("a\u009b31mb\u202ec"); got != "a?31mb?c" {
		t.Fatalf("SafeDisplayName(C1/BiDi) = %q", got)
	}
	if got := format.DeriveSingleFileName("...lzw", []string{"lzw"}); got == ".." || got == "." {
		t.Fatalf("DeriveSingleFileName returned unsafe %q", got)
	}

	dest := t.TempDir()
	var logBuf bytes.Buffer
	sink, err := NewSafeSink(format.ExtractOptions{DestDir: dest, Quiet: true}, &logBuf)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	sink.MaxEntryBytes = 10
	sink.MaxTotalBytes = 15
	sink.MaxEntries = 2

	// Entry exceeding MaxEntryBytes must fail and leave no temp/target file.
	if err := sink.WriteEntry(format.Entry{Name: "big.bin"}, bytes.NewReader(bytes.Repeat([]byte("A"), 11))); !errors.Is(err, ErrExtractionLimitExceeded) {
		t.Fatalf("expected ErrExtractionLimitExceeded for single entry, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "big.bin")); !os.IsNotExist(err) {
		t.Fatalf("oversized entry should not have been committed")
	}

	// Reset entry counter and test cumulative MaxTotalBytes.
	sink2, err := NewSafeSink(format.ExtractOptions{DestDir: dest, Quiet: true}, &logBuf)
	if err != nil {
		t.Fatal(err)
	}
	defer sink2.Close()
	sink2.MaxEntryBytes = 10
	sink2.MaxTotalBytes = 15
	sink2.MaxEntries = 5

	if err := sink2.WriteEntry(format.Entry{Name: "one.bin"}, bytes.NewReader(bytes.Repeat([]byte("A"), 9))); err != nil {
		t.Fatalf("first write failed: %v", err)
	}
	if err := sink2.WriteEntry(format.Entry{Name: "two.bin"}, bytes.NewReader(bytes.Repeat([]byte("B"), 8))); !errors.Is(err, ErrExtractionLimitExceeded) {
		t.Fatalf("expected ErrExtractionLimitExceeded for total archive budget, got %v", err)
	}

	// Test MaxEntries limit.
	sink3, err := NewSafeSink(format.ExtractOptions{DestDir: dest, TestOnly: true, Quiet: true}, &logBuf)
	if err != nil {
		t.Fatal(err)
	}
	sink3.MaxEntries = 1
	if err := sink3.WriteEntry(format.Entry{Name: "e1.txt"}, bytes.NewReader([]byte("x"))); err != nil {
		t.Fatal(err)
	}
	if err := sink3.WriteEntry(format.Entry{Name: "e2.txt"}, bytes.NewReader([]byte("y"))); !errors.Is(err, ErrExtractionLimitExceeded) {
		t.Fatalf("expected ErrExtractionLimitExceeded for max entries, got %v", err)
	}
}

func TestExtractDirCreateSubfoldersRejectsDotDotEscape(t *testing.T) {
	// Verify that an archive named "...hrx" (whose stem without ".hrx" is "..")
	// cannot escape destDir into destDir's parent when using -a -c (CreateSubfolders).
	parent := t.TempDir()
	srcDir := filepath.Join(parent, "src")
	destDir := filepath.Join(parent, "dest")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Create a file whose stem after stripping ".hrx" is ".." ("...hrx").
	// Even without format registration in internal/extract tests, test SanitizeRelPath + subfolder derivation directly.
	base := "...hrx"
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	if stem != ".." {
		t.Fatalf("precondition failed: stem=%q, want '..'", stem)
	}
	relSub, err := SanitizeRelPath(stem, true)
	if err == nil {
		t.Fatalf("SanitizeRelPath(%q) unexpectedly succeeded with %q", stem, relSub)
	}
	relSub, err = SanitizeRelPath(base, true)
	if err != nil {
		t.Fatalf("SanitizeRelPath(%q) failed: %v", base, err)
	}
	targetDir := filepath.Join(destDir, relSub)
	relCheck, err := filepath.Rel(destDir, targetDir)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		t.Fatalf("derived subfolder %q escaped destDir %q", targetDir, destDir)
	}
}
