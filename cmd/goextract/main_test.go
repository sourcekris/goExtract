package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
)

func TestCLIFormats(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"formats"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("formats exit code %d, stderr=%s", code, errOut.String())
	}
	for _, id := range []string{
		"acb", "ain", "alz", "amg", "applesingle", "ar7", "arg", "arh",
		"arhangel", "arq", "arx", "asd", "blink", "bsa", "car", "caz",
		"cmz", "cpz", "crlzh", "cru", "crunch", "dwc", "egg", "eri",
		"esp", "far", "gsarc", "ha", "hap", "hyp", "imp", "jar",
		"jrc", "kgb", "lbr", "lhark", "lim", "lza", "lzs", "lzw",
		"lzx", "lzz", "macbinary", "mar", "mdcd", "micrognosis", "mpc", "mw",
		"nsk", "pak", "paq", "pft", "pma", "put", "q", "rax",
		"rkv", "sar", "sky", "squeeze", "sqx", "sqz", "tsc", "uc",
		"uha", "uue", "x", "xie", "xxe", "yac", "zar", "zet",
		"zoo", "zpk",
	} {
		if !strings.Contains(out.String(), id) {
			t.Errorf("formats output missing %q:\n%s", id, out.String())
		}
	}
}

func TestCLIExtractIdentifyListTest(t *testing.T) {
	tmp := t.TempDir()

	// Write a ZAR archive with NO extension to prove content-first detection.
	zarBytes := testutil.DecodeGzipBase64(t, "H4sIAC2l2WEC/2NkU1B6xvKHudGAg4GBgZmBjSEgRA0A1UgQ4hUAAAA=")
	noExtPath := filepath.Join(tmp, "mystery_archive")
	if err := os.WriteFile(noExtPath, zarBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. identify --json
	var out, errOut bytes.Buffer
	if code := run([]string{"identify", "--json", noExtPath}, &out, &errOut); code != 0 {
		t.Fatalf("identify failed (code=%d): %s", code, errOut.String())
	}
	var rows []struct {
		File  string `json:"file"`
		Match struct {
			Kind string `json:"kind"`
			ID   string `json:"id"`
		} `json:"match"`
	}
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil {
		t.Fatalf("identify JSON unmarshal failed: %v\n%s", err, out.String())
	}
	if len(rows) != 1 || rows[0].Match.Kind != "native" || rows[0].Match.ID != "zar" {
		t.Fatalf("unexpected identify result: %+v", rows)
	}

	// 2. list
	out.Reset()
	errOut.Reset()
	if code := run([]string{"list", noExtPath}, &out, &errOut); code != 0 {
		t.Fatalf("list failed (code=%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Zip-Archiv (ZAR)") || !strings.Contains(out.String(), "DCL Implode") {
		t.Fatalf("unexpected list output:\n%s", out.String())
	}

	// 3. test
	out.Reset()
	errOut.Reset()
	if code := run([]string{"test", noExtPath}, &out, &errOut); code != 0 {
		t.Fatalf("test failed (code=%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "OK:") {
		t.Fatalf("unexpected test output:\n%s", out.String())
	}

	// 4. extract (with flags AFTER positional arg to test arg reordering)
	destDir := filepath.Join(tmp, "extracted")
	out.Reset()
	errOut.Reset()
	if code := run([]string{"extract", noExtPath, "-d", destDir}, &out, &errOut); code != 0 {
		t.Fatalf("extract failed (code=%d): %s", code, errOut.String())
	}
	got, err := os.ReadFile(filepath.Join(destDir, "0"))
	if err != nil {
		t.Fatalf("expected extracted file '0': %v", err)
	}
	if string(got) != "ZAR" {
		t.Fatalf("extracted content = %q, want %q", string(got), "ZAR")
	}

	// 5. Forced format for extensionless headerless MWSqueeze stream
	mwBytes := testutil.DecodeGzipBase64(t, "H4sIAE5Y0GEAA/Nd59MZtNRDUNeVAQDGhD51CwAAAA==")
	mwPath := filepath.Join(tmp, "rawdata")
	if err := os.WriteFile(mwPath, mwBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	mwDest := filepath.Join(tmp, "mw_out")
	out.Reset()
	errOut.Reset()
	if code := run([]string{"x", "-f", "mw", "-d", mwDest, mwPath}, &out, &errOut); code != 0 {
		t.Fatalf("mw extract failed (code=%d): %s", code, errOut.String())
	}
	gotMW, err := os.ReadFile(filepath.Join(mwDest, "rawdata.out"))
	if err != nil {
		t.Fatalf("expected rawdata.out: %v", err)
	}
	if string(gotMW) != "MWSQUEEZE" {
		t.Fatalf("mw content = %q, want MWSQUEEZE", string(gotMW))
	}
}

func TestCLISystemPackageMessage(t *testing.T) {
	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "standard.bin")
	if err := os.WriteFile(zipPath, []byte("PK\x03\x04\x14\x00\x00\x00\x08\x00"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code := run([]string{"extract", zipPath, "-d", tmp}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit code for system package format")
	}
	if !strings.Contains(errOut.String(), "unsupported common system package format") {
		t.Fatalf("stderr = %q, want 'unsupported common system package format'", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = run([]string{"identify", zipPath}, &out, &errOut)
	if code != 0 {
		t.Fatalf("identify exit code %d, stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "unsupported common system package format") {
		t.Fatalf("identify stdout = %q, want 'unsupported common system package format'", out.String())
	}
}

func TestCLIBatchExtract(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "in")
	subDir := filepath.Join(srcDir, "nested")
	destDir := filepath.Join(tmp, "out")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(srcDir, "a.cmz"),
		testutil.DecodeGzipBase64(t, "H4sIAOBW2mEC/3POSazkYGBgYAbieRIMJYwMTAwGDGxtJhe5frADABV2zPMdAAAA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "b.nsk"),
		testutil.DecodeGzipBase64(t, "H4sIABnc1mEC//ML9uZgYGBQcNipFsIMZDAaMLDN8Ynk+sEOAEadnJUaAAAA"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Non-archive file should be gracefully skipped in batch mode.
	if err := os.WriteFile(filepath.Join(srcDir, "notes.txt"), []byte("plain text file"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code := run([]string{"extract", "-a", "-r", "-c", "-d", destDir, srcDir}, &out, &errOut)
	if code != 0 {
		t.Fatalf("batch extract failed (code=%d)\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}

	aGot, err := os.ReadFile(filepath.Join(destDir, "a", "0"))
	if err != nil || string(aGot) != "CMZ" {
		t.Fatalf("a/0 = (%q, %v), want CMZ", string(aGot), err)
	}
	bGot, err := os.ReadFile(filepath.Join(destDir, "b", "0"))
	if err != nil || string(bGot) != "NSK" {
		t.Fatalf("b/0 = (%q, %v), want NSK", string(bGot), err)
	}
}
