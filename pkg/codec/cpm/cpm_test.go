package cpm

import (
	"bytes"
	"testing"
)

func TestCleanHeaderNameAndReadField(t *testing.T) {
	cases := []struct {
		in   []byte
		want string
	}{
		{[]byte("README.DOC"), "README.DOC"},
		{[]byte("HELLO.TXTextra[some comment]\x01date"), "HELLO.TXT"},
		{[]byte{'0' | 0x80, '.'}, "0"},
		{[]byte("BAD\x07NAME"), ""},
	}
	for _, tc := range cases {
		if got := CleanHeaderName(tc.in); got != tc.want {
			t.Errorf("CleanHeaderName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	stream := []byte("prefixSAMPLE.ASM[v1]\x01\x99\x00tail")
	name, consumed, err := ReadHeaderNameField(bytes.NewReader(stream), int64(len(stream)), 6, 64)
	if err != nil || name != "SAMPLE.ASM" || consumed != 17 {
		t.Fatalf("ReadHeaderNameField = (%q, %d, %v), want (SAMPLE.ASM, 17, nil)", name, consumed, err)
	}

	fcb := FormatFCB83([]byte{'R', 'E', 'A', 'D', ' ', ' ', ' ', ' '}, []byte{'M' | 0x80, 'E', ' '})
	if fcb != "read.me" {
		t.Fatalf("FormatFCB83 = %q, want read.me", fcb)
	}
}
