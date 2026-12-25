package uue

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements Unix UUencode (.uue / .uu) extraction.
type Format struct{}

func (f *Format) ID() string           { return "uue" }
func (f *Format) Name() string         { return "UUencode (UUE)" }
func (f *Format) Extensions() []string { return []string{"uue", "uu"} }
func (f *Format) Headerless() bool     { return false }

type uueMember struct {
	name string
	data []byte
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 14 {
		return format.ProbeResult{}
	}
	items, err := parseAll(r, size)
	if err != nil || len(items) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func parseBeginHeader(line string) (string, bool) {
	if !strings.HasPrefix(line, "begin ") {
		return "", false
	}
	rest := strings.TrimPrefix(line, "begin ")
	sp := strings.IndexByte(rest, ' ')
	if sp < 3 || sp > 4 {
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

func uuVal(b byte) (byte, bool) {
	if b < 0x20 || b > 0x60 {
		return 0, false
	}
	return (b - 0x20) & 0x3f, true
}

func decodeUULine(line string) ([]byte, bool, error) {
	if line == "" || line == "`" || line == " " {
		return nil, true, nil
	}
	nVal, ok := uuVal(line[0])
	if !ok {
		return nil, false, fmt.Errorf("uue: invalid length character 0x%02x", line[0])
	}
	n := int(nVal)
	if n == 0 {
		return nil, true, nil
	}
	if n > 45 {
		return nil, false, fmt.Errorf("uue: line byte count %d exceeds 45", n)
	}
	groups := (n + 2) / 3
	needChars := groups * 4
	payload := line[1:]
	if len(payload) < needChars {
		return nil, false, fmt.Errorf("uue: short encoded line (got %d chars, need %d)", len(payload), needChars)
	}
	// Reject extra non-space trailing characters so XXencode lines cannot mis-parse as UUencode.
	if len(strings.TrimRight(payload[needChars:], " \t")) > 0 {
		return nil, false, fmt.Errorf("uue: unexpected trailing characters on line")
	}

	out := make([]byte, 0, n)
	for g := 0; g < groups; g++ {
		c0, ok0 := uuVal(payload[g*4])
		c1, ok1 := uuVal(payload[g*4+1])
		c2, ok2 := uuVal(payload[g*4+2])
		c3, ok3 := uuVal(payload[g*4+3])
		if !ok0 || !ok1 || !ok2 || !ok3 {
			return nil, false, fmt.Errorf("uue: character out of UUencode range")
		}
		b0 := (c0 << 2) | (c1 >> 4)
		b1 := (c1 << 4) | (c2 >> 2)
		b2 := (c2 << 6) | c3
		if len(out) < n {
			out = append(out, b0)
		}
		if len(out) < n {
			out = append(out, b1)
		}
		if len(out) < n {
			out = append(out, b2)
		}
	}
	return out, false, nil
}

func parseAll(r io.ReaderAt, size int64) ([]uueMember, error) {
	sr := io.NewSectionReader(r, 0, size)
	sc := bufio.NewScanner(sr)
	sc.Buffer(make([]byte, 0, 4096), 1024*1024)

	var members []uueMember
	inBlock := false
	hasMetaFX := false
	var curName string
	var curBuf bytes.Buffer
	lineCount := 0

	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if !inBlock {
			// Guard against misidentifying XXencode files that begin with "meta ... fx".
			if strings.HasPrefix(line, "meta ") && strings.Contains(line, " fx") {
				hasMetaFX = true
			}
			if name, ok := parseBeginHeader(line); ok {
				if hasMetaFX {
					return nil, fmt.Errorf("uue: XXencode meta header present")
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
				return nil, fmt.Errorf("uue: empty uuencode block")
			}
			members = append(members, uueMember{
				name: curName,
				data: append([]byte(nil), curBuf.Bytes()...),
			})
			inBlock = false
			continue
		}

		chunk, isZero, err := decodeUULine(line)
		if err != nil {
			return nil, err
		}
		lineCount++
		if !isZero {
			curBuf.Write(chunk)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if inBlock || len(members) == 0 {
		return nil, fmt.Errorf("uue: no complete uuencode blocks found")
	}
	return members, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	items, err := parseAll(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(items))
	for i, it := range items {
		out[i] = format.Entry{
			Name:   it.name,
			Size:   int64(len(it.data)),
			Method: "UUencode",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	items, err := parseAll(r, size)
	if err != nil {
		return err
	}
	for _, it := range items {
		entry := format.Entry{
			Name:   it.name,
			Size:   int64(len(it.data)),
			Method: "UUencode",
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(it.data)); err != nil {
			return err
		}
	}
	return nil
}
