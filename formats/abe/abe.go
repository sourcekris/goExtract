// Package abe implements extraction for Brad Templeton's ABE
// (ASCII-Binary-Encoding) archives, supporting both ABE1 (3-set, 86 printables)
// and ABE2 (4-set, 64 printables) with per-line, file-sum, and CRC-32 checks.
package abe

import (
	"bufio"
	"bytes"
	"fmt"
	"hash/crc32"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	numSafe       = 64
	csumMod       = 65536
	fprint        = '%' // 37
	nprints       = 86
	maxProbeBytes = 8 << 10
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Brad Templeton's ABE archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "abe" }
func (f *Format) Name() string         { return "Brad Templeton ABE" }
func (f *Format) Extensions() []string { return []string{"abe"} }
func (f *Format) Headerless() bool     { return false }

// bconv converts a 64-symbol ABE safe character ('.', '/', '0'..'9', 'A'..'Z', 'a'..'z')
// into an integer 0..63, or returns -1 if out of range.
func bconv(c byte) int {
	switch {
	case c == '.' || c == '/':
		return int(c - '.')
	case c >= '0' && c <= '9':
		return int(c - '0' + 2)
	case c >= 'A' && c <= 'Z':
		return int(c - 'A' + 12)
	case c >= 'a' && c <= 'z':
		return int(c - 'a' + 38)
	default:
		return -1
	}
}

func checkLineSum(line string) (int, bool) {
	if len(line) < 5 || line[0] < 'T' || line[0] > 'Z' {
		return 0, false
	}
	want := bconv(line[3])
	if want < 0 {
		return 0, false
	}
	sum := 0
	for i := 4; i < len(line); i++ {
		sum += int(line[i])
	}
	if sum%numSafe != want {
		return 0, false
	}
	return sum, true
}

type decodedFile struct {
	name    string
	data    []byte
	modTime time.Time
	style   string
}

func decodeAll(r io.ReaderAt, size int64) ([]decodedFile, error) {
	sr := io.NewSectionReader(r, 0, size)
	sc := bufio.NewScanner(sr)
	sc.Buffer(make([]byte, 4096), 1<<20)

	var files []decodedFile

	inFile := false
	style := 0 // 1 = ABE1, 2 = ABE2
	var wb1 [3][nprints]byte
	var wb2 [4][numSafe]byte
	var out bytes.Buffer
	var expectedSum int
	var uname, fname string
	var wantSize int64 = -1
	var hasCRC bool
	var wantCRC uint32
	var modTime time.Time

	resetFile := func() {
		inFile = false
		style = 0
		wb1 = [3][nprints]byte{}
		wb2 = [4][numSafe]byte{}
		out.Reset()
		expectedSum = 0
		uname = ""
		fname = ""
		wantSize = -1
		hasCRC = false
		wantCRC = 0
		modTime = time.Time{}
	}

	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		sum, ok := checkLineSum(line)
		if !ok {
			continue
		}
		body := line[4:]
		if len(body) >= 2 && body[0] == '#' && body[1] == '#' {
			if len(body) < 3 {
				continue
			}
			switch body[2] {
			case 'S':
				resetFile()
				switch {
				case strings.HasSuffix(body, ",ABE1"):
					style = 1
				case strings.HasSuffix(body, ",ABE2"):
					style = 2
				default:
					return nil, fmt.Errorf("abe: unsupported encoding style in %q", body)
				}
				inFile = true
			case 'E':
				if !inFile {
					continue
				}
				wantSum, err := strconv.Atoi(strings.TrimSpace(body[3:]))
				if err != nil {
					return nil, fmt.Errorf("abe: invalid checksum line %q", body)
				}
				if expectedSum != wantSum {
					return nil, fmt.Errorf("abe: checksum mismatch (got %d, want %d)", expectedSum, wantSum)
				}
				raw := append([]byte(nil), out.Bytes()...)
				if wantSize >= 0 && int64(len(raw)) != wantSize {
					return nil, fmt.Errorf("abe: size mismatch (got %d, want %d)", len(raw), wantSize)
				}
				if hasCRC {
					if got := crc32.ChecksumIEEE(raw); got != wantCRC {
						return nil, fmt.Errorf("abe: CRC-32 mismatch (got %d, want %d)", got, wantCRC)
					}
				}
				rawName := fname
				if rawName == "" {
					rawName = uname
				}
				name, err := archiveutil.CleanName([]byte(rawName))
				if err != nil || name == "" {
					name = fmt.Sprintf("file_%02d.bin", len(files)+1)
				}
				styleName := "ABE1"
				if style == 2 {
					styleName = "ABE2"
				}
				files = append(files, decodedFile{
					name:    name,
					data:    raw,
					modTime: modTime,
					style:   styleName,
				})
				resetFile()
			}
			continue
		}

		if !inFile {
			continue
		}

		if len(body) >= 2 && body[0] == '$' && body[1] == '$' {
			kv := body[2:]
			if eq := strings.IndexByte(kv, '='); eq > 0 {
				k, v := kv[:eq], kv[eq+1:]
				switch k {
				case "uname":
					uname = v
				case "fname":
					fname = v
				case "size":
					if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
						wantSize = n
						if _, err := archiveutil.CheckOutputSize(wantSize, 0); err != nil {
							return nil, fmt.Errorf("abe: %w", err)
						}
					}
				case "date":
					if secs, err := strconv.ParseInt(v, 10, 64); err == nil && secs > 0 {
						modTime = time.Unix(secs, 0).UTC()
					}
				case "filecrc32":
					if c, err := strconv.ParseUint(v, 10, 32); err == nil {
						wantCRC = uint32(c)
						hasCRC = true
					}
				}
			}
			continue
		}

		if len(body) >= 2 && body[0] == '"' && body[1] == '"' {
			mapData := body[2:]
			if style == 1 {
				if len(mapData) < 1+8*5 {
					return nil, fmt.Errorf("abe: truncated ABE1 map line")
				}
				row := int(mapData[0]) - fprint
				if row < 0 || row >= 8 {
					return nil, fmt.Errorf("abe: invalid ABE1 map row %d", row)
				}
				base := row * 32
				for i := 0; i < 8; i++ {
					setby := int(mapData[1+4+i*5]) - fprint
					if setby < 0 {
						return nil, fmt.Errorf("abe: invalid ABE1 set selector")
					}
					for by := 3; by >= 0; by-- {
						idx := int(mapData[1+i*5+by]) - fprint
						if idx < 0 || idx >= nprints {
							return nil, fmt.Errorf("abe: ABE1 map char out of range")
						}
						wb1[setby%3][idx] = byte(base + i*4 + by)
						setby /= 3
					}
				}
			} else {
				if len(mapData) < 1+16*3 {
					return nil, fmt.Errorf("abe: truncated ABE2 map line")
				}
				row := bconv(mapData[0])
				if row < 0 || row >= 8 {
					return nil, fmt.Errorf("abe: invalid ABE2 map row %d", row)
				}
				base := row * 32
				for i := 0; i < 16; i++ {
					setby := bconv(mapData[1+2+i*3])
					if setby < 0 {
						return nil, fmt.Errorf("abe: invalid ABE2 set selector")
					}
					for by := 1; by >= 0; by-- {
						idx := bconv(mapData[1+i*3+by])
						if idx < 0 || idx >= numSafe {
							return nil, fmt.Errorf("abe: ABE2 map char out of range")
						}
						wb2[setby%4][idx] = byte(base + i*2 + by)
						setby /= 4
					}
				}
			}
			continue
		}

		// Data line
		expectedSum = (expectedSum + sum) % csumMod
		if style == 1 {
			for i := 0; i < len(body); i++ {
				c := body[i]
				switch {
				case c == '{' || c == '|':
					if i+1 >= len(body) {
						return nil, fmt.Errorf("abe: truncated ABE1 escape")
					}
					i++
					idx := int(body[i]) - fprint
					if idx < 0 || idx >= nprints {
						return nil, fmt.Errorf("abe: invalid ABE1 char 0x%02x", body[i])
					}
					out.WriteByte(wb1[1+int(c-'{')][idx])
				case c >= '!' && c <= '$':
					if i+2 >= len(body) {
						return nil, fmt.Errorf("abe: truncated ABE1 pair escape")
					}
					d := int(c - '!')
					i++
					idx1 := int(body[i]) - fprint
					i++
					idx2 := int(body[i]) - fprint
					if idx1 < 0 || idx1 >= nprints || idx2 < 0 || idx2 >= nprints {
						return nil, fmt.Errorf("abe: invalid ABE1 pair char")
					}
					out.WriteByte(wb1[1+d/2][idx1])
					out.WriteByte(wb1[1+d%2][idx2])
				case c == '}' || c == '~':
					if i+3 >= len(body) {
						return nil, fmt.Errorf("abe: truncated ABE1 triple escape")
					}
					i++
					idx1 := int(body[i]) - fprint
					i++
					idx2 := int(body[i]) - fprint
					i++
					idx3 := int(body[i]) - fprint
					if idx1 < 0 || idx1 >= nprints || idx2 < 0 || idx2 >= nprints || idx3 < 0 || idx3 >= nprints {
						return nil, fmt.Errorf("abe: invalid ABE1 triple char")
					}
					out.WriteByte(wb1[1][idx1])
					out.WriteByte(wb1[0][idx2])
					out.WriteByte(wb1[1+int(c-'}')][idx3])
				default:
					idx := int(c) - fprint
					if idx < 0 || idx >= nprints {
						return nil, fmt.Errorf("abe: invalid ABE1 data char 0x%02x", c)
					}
					out.WriteByte(wb1[0][idx])
				}
			}
		} else {
			for i := 0; i < len(body); i++ {
				c := body[i]
				switch {
				case c == '+' || c == ',' || c == '-':
					if i+1 >= len(body) {
						return nil, fmt.Errorf("abe: truncated ABE2 escape")
					}
					i++
					idx := bconv(body[i])
					if idx < 0 {
						return nil, fmt.Errorf("abe: invalid ABE2 char 0x%02x", body[i])
					}
					out.WriteByte(wb2[1+int(c-'+')][idx])
				case c >= '"' && c <= '*':
					if i+2 >= len(body) {
						return nil, fmt.Errorf("abe: truncated ABE2 pair escape")
					}
					d := int(c - '"')
					i++
					idx1 := bconv(body[i])
					i++
					idx2 := bconv(body[i])
					if idx1 < 0 || idx2 < 0 {
						return nil, fmt.Errorf("abe: invalid ABE2 pair char")
					}
					out.WriteByte(wb2[1+d/3][idx1])
					out.WriteByte(wb2[1+d%3][idx2])
				case c == '_' || (c >= ':' && c <= '@'):
					if i+3 >= len(body) {
						return nil, fmt.Errorf("abe: truncated ABE2 triple escape")
					}
					d := 7
					if c != '_' {
						d = int(c - ':')
					}
					i++
					idx1 := bconv(body[i])
					i++
					idx2 := bconv(body[i])
					i++
					idx3 := bconv(body[i])
					if idx1 < 0 || idx2 < 0 || idx3 < 0 {
						return nil, fmt.Errorf("abe: invalid ABE2 triple char")
					}
					out.WriteByte(wb2[1+d/3][idx1])
					out.WriteByte(wb2[0][idx2])
					out.WriteByte(wb2[1+d%3][idx3])
				default:
					idx := bconv(c)
					if idx < 0 {
						return nil, fmt.Errorf("abe: invalid ABE2 data char 0x%02x", c)
					}
					out.WriteByte(wb2[0][idx])
				}
			}
		}
		if int64(out.Len()) > archiveutil.DefaultMaxMemberBytes {
			return nil, fmt.Errorf("abe: output exceeds safety limit")
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("abe: read error: %w", err)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("abe: no valid ABE files found")
	}
	return files, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 40 {
		return format.ProbeResult{}
	}
	scanLen := size
	if scanLen > maxProbeBytes {
		scanLen = maxProbeBytes
	}
	buf, err := archiveutil.ReadSlice(r, size, 0, scanLen)
	if err != nil {
		return format.ProbeResult{}
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(buf), "\r\n", "\n"), "\n") {
		if _, ok := checkLineSum(line); !ok {
			continue
		}
		body := line[4:]
		if strings.HasPrefix(body, "##S") {
			if strings.HasSuffix(body, ",ABE1") {
				return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "ABE1"}
			}
			if strings.HasSuffix(body, ",ABE2") {
				return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "ABE2"}
			}
		}
	}
	return format.ProbeResult{}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	files, err := decodeAll(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(files))
	for i, df := range files {
		out[i] = format.Entry{
			Name:    df.name,
			Size:    int64(len(df.data)),
			ModTime: df.modTime,
			Method:  df.style,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	files, err := decodeAll(r, size)
	if err != nil {
		return err
	}
	for _, df := range files {
		if err := sink.WriteEntry(format.Entry{
			Name:    df.name,
			Size:    int64(len(df.data)),
			ModTime: df.modTime,
			Method:  df.style,
		}, bytes.NewReader(df.data)); err != nil {
			return err
		}
	}
	return nil
}
