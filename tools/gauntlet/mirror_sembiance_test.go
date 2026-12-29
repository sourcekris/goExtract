package main

import (
	"testing"
	"time"
)

func TestParseNginxIndexAndSafeNames(t *testing.T) {
	sample := `<html>
<body>
<h1>Index of /fileFormatSamples/archive/ace/</h1><hr><pre><a href="../">../</a>
<a href="subDir/">subDir/</a>                                      14-Mar-2022 01:58                   -
<a href="ALCHT.ACE">ALCHT.ACE</a>                                          14-Mar-2022 01:57                 255
<a href="alcht.ace">alcht.ace</a>                                          14-Mar-2022 01:57                 512
<a href="bad%3Aname%3F.ace">bad:name?.ace</a>                                  14-Mar-2022 01:57                1024
<a href="CON.ace">CON.ace</a>                                              14-Mar-2022 01:57                  10
</pre><hr></body></html>`

	dirs, files := parseNginxIndex(sample)
	if len(dirs) != 1 || dirs[0] != "subDir" {
		t.Fatalf("dirs = %v, want [subDir]", dirs)
	}
	if len(files) != 4 {
		t.Fatalf("files len = %d, want 4", len(files))
	}
	seen := make(map[string]bool)
	for _, f := range files {
		if f.LocalName == "" {
			t.Errorf("empty LocalName for %+v", f)
		}
		if seen[f.LocalName] {
			t.Errorf("duplicate LocalName %q", f.LocalName)
		}
		seen[f.LocalName] = true
	}
	if got := sanitizeWinFileName("CON.ace"); got != "_CON.ace" {
		t.Errorf("sanitizeWinFileName(CON.ace) = %q, want _CON.ace", got)
	}
	if got := sanitizeWinFileName("a:b?c*d.bin"); got != "a_b_c_d.bin" {
		t.Errorf("sanitizeWinFileName(a:b?c*d.bin) = %q, want a_b_c_d.bin", got)
	}
}

func TestFormatDurationAndHybridETA(t *testing.T) {
	if got := formatDurationHuman(42 * time.Second); got != "42s" {
		t.Errorf("42s -> %q", got)
	}
	if got := formatDurationHuman(14*time.Minute + 22*time.Second); got != "14m 22s" {
		t.Errorf("14m22s -> %q", got)
	}
	if got := formatDurationHuman(2*time.Hour + 54*time.Minute); got != "2h 54m" {
		t.Errorf("2h54m -> %q", got)
	}
	if got := formatDurationHuman(28*time.Hour + 12*time.Minute); got != "1d 4h 12m" {
		t.Errorf("1d4h12m -> %q", got)
	}
	eta, bps := estimateRemaining(100, 100<<20, time.Second, 1024, 0, 0, 0, 0)
	if bps != 1024*1024 {
		t.Errorf("bps = %v, want %v", bps, 1024*1024)
	}
	if eta < 200*time.Second || eta > 260*time.Second {
		t.Errorf("eta = %v, want ~227s", eta)
	}
}
