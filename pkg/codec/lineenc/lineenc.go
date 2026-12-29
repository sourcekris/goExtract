// Package lineenc implements shared bounded probing, listing, and extraction
// for line-oriented 4-character-to-3-byte `begin <mode> <name>` text encodings
// (Unix UUencode and XXencode).
package lineenc

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	// maxProbePreambleBytes bounds how far into a file Probe searches for a
	// "begin <mode> <name>" header so large non-text/log files are rejected in O(1).
	maxProbePreambleBytes = 64 << 10
	// minProbeValidDataLines accepts a large block during Probe once this many
	// consecutive valid encoded body lines decode cleanly without errors.
	minProbeValidDataLines = 16
)

// Spec defines the alphabet and framing rules of a line-oriented text encoding.
type Spec struct {
	ID                string
	Method            string
	DecodeChar        func(byte) (byte, bool)
	IsZeroLine        func(string) bool
	RejectMetaFX      bool
	AllowLineChecksum bool
}

// Member holds a decoded member from a UUencode or XXencode stream.
type Member struct {
	Name string
	Data []byte
}

// ParseBeginHeader parses a "begin <octal-mode> <filename>" header line.
func ParseBeginHeader(line string) (string, bool) {
	if !strings.HasPrefix(line, "begin ") {
		return "", false
	}
	rest := strings.TrimPrefix(line, "begin ")
	sp := strings.IndexByte(rest, ' ')
	if sp < 1 || sp > 4 {
		return "", false
	}
	mode := rest[:sp]
	for i := 0; i < len(mode); i++ {
		if mode[i] < '0' || mode[i] > '7' {
			return "", false
		}
	}
	name := strings.TrimSpace(rest[sp+1:])
	if name == "" {
		return "", false
	}
	return name, true
}

// DecodeLine decodes a single encoded payload line into up to 45 bytes.
func (s *Spec) DecodeLine(line string) ([]byte, bool, error) {
	if s.IsZeroLine(line) {
		return nil, true, nil
	}
	nVal, ok := s.DecodeChar(line[0])
	if !ok {
		return nil, false, fmt.Errorf("%s: invalid length character 0x%02x", s.ID, line[0])
	}
	n := int(nVal)
	if n == 0 {
		return nil, true, nil
	}
	if n > 45 {
		return nil, false, fmt.Errorf("%s: line byte count %d exceeds 45", s.ID, n)
	}
	groups := (n + 2) / 3
	needChars := groups * 4
	minChars := (n*8 + 5) / 6
	payload := line[1:]
	if len(payload) < minChars {
		return nil, false, fmt.Errorf("%s: short encoded line (got %d chars, need %d)", s.ID, len(payload), needChars)
	}
	if len(payload) < needChars {
		// Some historical encoders omit the trailing unused padding character
		// on the final partial 4-char group.
		padChar := byte(' ')
		if s.ID == "xxe" {
			padChar = '+'
		}
		payload += strings.Repeat(string(padChar), needChars-len(payload))
	} else {
		trailing := strings.TrimRight(payload[needChars:], " \t")
		if len(trailing) > 0 {
			// Classic Dumas/BBS UUencode appends a single printable checksum character.
			if !(s.AllowLineChecksum && len(trailing) == 1 && trailing[0] >= 0x20 && trailing[0] <= 0x7e) {
				return nil, false, fmt.Errorf("%s: unexpected trailing characters on line", s.ID)
			}
		}
	}

	var out [45]byte
	outLen := 0
	for g := 0; g < groups; g++ {
		c0, ok0 := s.DecodeChar(payload[g*4])
		c1, ok1 := s.DecodeChar(payload[g*4+1])
		c2, ok2 := s.DecodeChar(payload[g*4+2])
		c3, ok3 := s.DecodeChar(payload[g*4+3])
		if !ok0 || !ok1 || !ok2 || !ok3 {
			return nil, false, fmt.Errorf("%s: character outside %s alphabet", s.ID, s.Method)
		}
		b0 := (c0 << 2) | (c1 >> 4)
		b1 := (c1 << 4) | (c2 >> 2)
		b2 := (c2 << 6) | c3
		if outLen < n {
			out[outLen] = b0
			outLen++
		}
		if outLen < n {
			out[outLen] = b1
			outLen++
		}
		if outLen < n {
			out[outLen] = b2
			outLen++
		}
	}
	return out[:outLen], false, nil
}

// Probe performs bounded content detection without scanning or decoding entire
// multi-megabyte files into memory.
func (s *Spec) Probe(r io.ReaderAt, size int64) bool {
	if size < 14 {
		return false
	}
	// If the entire file fits within maxProbePreambleBytes, validate completely
	// so multi-block or truncated small fixtures behave identically to ParseAll.
	if size <= maxProbePreambleBytes {
		items, err := s.ParseAll(r, size)
		return err == nil && len(items) > 0
	}

	sr := io.NewSectionReader(r, 0, maxProbePreambleBytes)
	sc := bufio.NewScanner(sr)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)

	inBlock := false
	hasMetaFX := false
	lineCount := 0
	nonZeroLines := 0

	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if !inBlock {
			if s.RejectMetaFX && strings.HasPrefix(line, "meta ") && strings.Contains(line, " fx") {
				hasMetaFX = true
			}
			if _, ok := ParseBeginHeader(line); ok {
				if s.RejectMetaFX && hasMetaFX {
					return false
				}
				inBlock = true
				lineCount = 0
				nonZeroLines = 0
			}
			continue
		}

		if line == "end" {
			return lineCount > 0
		}
		_, isZero, err := s.DecodeLine(line)
		if err != nil {
			return false
		}
		lineCount++
		if !isZero {
			nonZeroLines++
			if nonZeroLines >= minProbeValidDataLines {
				return true
			}
		}
	}
	return false
}

// ParseAll decodes all complete begin..end blocks in r.
func (s *Spec) ParseAll(r io.ReaderAt, size int64) ([]Member, error) {
	sr := io.NewSectionReader(r, 0, size)
	sc := bufio.NewScanner(sr)
	sc.Buffer(make([]byte, 0, 4096), 1024*1024)

	var members []Member
	inBlock := false
	hasMetaFX := false
	var curName string
	var curBuf bytes.Buffer
	lineCount := 0

	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if !inBlock {
			if s.RejectMetaFX && strings.HasPrefix(line, "meta ") && strings.Contains(line, " fx") {
				hasMetaFX = true
			}
			if name, ok := ParseBeginHeader(line); ok {
				if s.RejectMetaFX && hasMetaFX {
					return nil, fmt.Errorf("%s: XXencode meta header present", s.ID)
				}
				inBlock = true
				curName = name
				curBuf.Reset()
				lineCount = 0
			}
			continue
		}

		if line == "end" {
			if lineCount == 0 {
				return nil, fmt.Errorf("%s: empty %s block", s.ID, s.ID)
			}
			members = append(members, Member{
				Name: curName,
				Data: append([]byte(nil), curBuf.Bytes()...),
			})
			inBlock = false
			continue
		}

		chunk, isZero, err := s.DecodeLine(line)
		if err != nil {
			return nil, err
		}
		lineCount++
		if !isZero {
			if int64(curBuf.Len()+len(chunk)) > archiveutil.DefaultMaxMemberBytes {
				return nil, archiveutil.ErrSizeLimitExceeded
			}
			curBuf.Write(chunk)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if inBlock || len(members) == 0 {
		return nil, fmt.Errorf("%s: no complete %s blocks found", s.ID, s.ID)
	}
	return members, nil
}

// List returns format.Entry records for all decoded members.
func (s *Spec) List(r io.ReaderAt, size int64) ([]format.Entry, error) {
	items, err := s.ParseAll(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(items))
	for i, it := range items {
		out[i] = format.Entry{
			Name:   it.Name,
			Size:   int64(len(it.Data)),
			Method: s.Method,
		}
	}
	return out, nil
}

// Extract decodes all members and writes them to sink.
func (s *Spec) Extract(r io.ReaderAt, size int64, sink format.EntrySink) error {
	items, err := s.ParseAll(r, size)
	if err != nil {
		return err
	}
	for _, it := range items {
		entry := format.Entry{
			Name:   it.Name,
			Size:   int64(len(it.Data)),
			Method: s.Method,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(it.Data)); err != nil {
			return err
		}
	}
	return nil
}
