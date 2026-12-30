// Package binscii implements extraction for Apple II BinSCII (.bsc/.bsq)
// text-encoded archives with CRC-16/XMODEM header and segment verification.
package binscii

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	segMarker      = "FiLeStArTfIlEsTaRt"
	unitsPerLine   = 16
	encPerLine     = unitsPerLine * 4 // 64
	decPerLine     = unitsPerLine * 3 // 48
	maxProbeBytes  = 16 << 10
	maxLineLength  = 1024
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Apple II BinSCII archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "binscii" }
func (f *Format) Name() string         { return "Apple II BinSCII" }
func (f *Format) Extensions() []string { return []string{"bsc", "bsq"} }
func (f *Format) Headerless() bool     { return false }

func crc16XMODEM(crc uint16, data []byte) uint16 {
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func prodosTime(dateRaw, timeRaw uint16) time.Time {
	if dateRaw == 0 {
		return time.Time{}
	}
	day := int(dateRaw & 0x1f)
	month := int((dateRaw >> 5) & 0x0f)
	year := int((dateRaw >> 9) & 0x7f)
	if year < 40 {
		year += 2000
	} else {
		year += 1900
	}
	if month < 1 || month > 12 || day < 1 || day > 31 {
		return time.Time{}
	}
	min := int(timeRaw & 0x3f)
	hour := int((timeRaw >> 8) & 0x1f)
	if hour > 23 || min > 59 {
		hour, min = 0, 0
	}
	return time.Date(year, time.Month(month), day, hour, min, 0, 0, time.UTC)
}

func decodeUnits(src []byte, bmap *[256]int8, units int, dst []byte) error {
	if len(src) < units*4 {
		return fmt.Errorf("binscii: truncated encoded line (%d < %d)", len(src), units*4)
	}
	for i := 0; i < units; i++ {
		var ib [4]byte
		for j := 0; j < 4; j++ {
			v := bmap[src[i*4+j]]
			if v < 0 {
				return fmt.Errorf("binscii: invalid alphabet byte 0x%02x", src[i*4+j])
			}
			ib[j] = byte(v)
		}
		dst[i*3+0] = (ib[3] << 2) | (ib[2] >> 4)
		dst[i*3+1] = ((ib[2] & 0x0f) << 4) | (ib[1] >> 2)
		dst[i*3+2] = ((ib[1] & 0x03) << 6) | ib[0]
	}
	return nil
}

func buildAlphabet(line []byte) ([256]int8, error) {
	var bmap [256]int8
	for i := range bmap {
		bmap[i] = -1
	}
	if len(line) < 64 {
		return bmap, fmt.Errorf("binscii: alphabet line too short (%d)", len(line))
	}
	for i := 0; i < 64; i++ {
		c := line[i]
		if c <= 0x20 || c >= 0x7f || bmap[c] != -1 {
			return bmap, fmt.Errorf("binscii: invalid or duplicate alphabet char 0x%02x", c)
		}
		bmap[c] = int8(i)
	}
	return bmap, nil
}

type segHeader struct {
	name    string
	origLen int64
	segOff  int64
	segLen  int64
	modTime time.Time
}

func parseSegHeader2(line []byte, bmap *[256]int8) (*segHeader, error) {
	if len(line) < 52 {
		return nil, fmt.Errorf("binscii: header2 too short (%d)", len(line))
	}
	if line[0] < 65 || line[0] > 79 {
		return nil, fmt.Errorf("binscii: invalid filename length code 0x%02x", line[0])
	}
	fnLen := int(line[0] - 64)
	rawName := line[1 : 1+fnLen]
	var dec [27]byte
	if err := decodeUnits(line[16:52], bmap, 9, dec[:]); err != nil {
		return nil, err
	}
	origLen := int64(uint32(dec[0]) | (uint32(dec[1]) << 8) | (uint32(dec[2]) << 16))
	segOff := int64(uint32(dec[3]) | (uint32(dec[4]) << 8) | (uint32(dec[5]) << 16))
	modDate := binary.LittleEndian.Uint16(dec[17:19])
	modTime := binary.LittleEndian.Uint16(dec[19:21])
	segLen := int64(uint32(dec[21]) | (uint32(dec[22]) << 8) | (uint32(dec[23]) << 16))
	hdrCRC := binary.LittleEndian.Uint16(dec[24:26])
	if calc := crc16XMODEM(0, dec[:24]); calc != hdrCRC {
		return nil, fmt.Errorf("binscii: header CRC mismatch (got 0x%04x, want 0x%04x)", calc, hdrCRC)
	}
	name, err := archiveutil.CleanName(rawName)
	if err != nil || name == "" {
		name = "binscii.out"
	}
	return &segHeader{
		name:    name,
		origLen: origLen,
		segOff:  segOff,
		segLen:  segLen,
		modTime: prodosTime(modDate, modTime),
	}, nil
}

func trimLeftJunk(b []byte) []byte {
	i := 0
	for i < len(b) && b[i] <= 0x20 {
		i++
	}
	b = b[i:]
	for len(b) > 0 && (b[len(b)-1] == '\r' || b[len(b)-1] == '\n') {
		b = b[:len(b)-1]
	}
	return b
}

type decodedFile struct {
	name    string
	origLen int64
	modTime time.Time
	data    []byte
}

func decodeAll(r io.ReaderAt, size int64, extractData bool) ([]decodedFile, error) {
	sr := io.NewSectionReader(r, 0, size)
	sc := bufio.NewScanner(sr)
	sc.Buffer(make([]byte, 4096), 1<<20)

	const (
		stateNeutral = iota
		stateHeader1
		stateHeader2
		stateData
		stateCRC
	)

	state := stateNeutral
	var bmap [256]int8
	var curSeg *segHeader
	var segProcessed int64
	var segCRC uint16

	var files []decodedFile
	var curFile *decodedFile
	var curBuf bytes.Buffer
	var curWritten int64
	var lineDec [decPerLine]byte

	flushCur := func() error {
		if curFile == nil {
			return nil
		}
		if curWritten != curFile.origLen {
			return fmt.Errorf("binscii: %s: incomplete file (got %d, want %d)", curFile.name, curWritten, curFile.origLen)
		}
		if extractData {
			curFile.data = append([]byte(nil), curBuf.Bytes()...)
		}
		files = append(files, *curFile)
		curFile = nil
		curBuf.Reset()
		curWritten = 0
		return nil
	}

	for sc.Scan() {
		line := trimLeftJunk(sc.Bytes())
		switch state {
		case stateNeutral:
			if bytes.HasPrefix(line, []byte(segMarker)) {
				state = stateHeader1
			}
		case stateHeader1:
			var err error
			bmap, err = buildAlphabet(line)
			if err != nil {
				return nil, err
			}
			state = stateHeader2
		case stateHeader2:
			h, err := parseSegHeader2(line, &bmap)
			if err != nil {
				return nil, err
			}
			if _, err := archiveutil.CheckOutputSize(h.origLen, 0); err != nil {
				return nil, fmt.Errorf("binscii: %w", err)
			}
			if h.segOff == 0 {
				if err := flushCur(); err != nil {
					return nil, err
				}
				curFile = &decodedFile{
					name:    h.name,
					origLen: h.origLen,
					modTime: h.modTime,
				}
				curBuf.Reset()
				if extractData && h.origLen > 0 {
					curBuf.Grow(int(h.origLen))
				}
				curWritten = 0
			} else {
				if curFile == nil || h.segOff != curWritten {
					return nil, fmt.Errorf("binscii: out-of-order segment offset %d (have %d)", h.segOff, curWritten)
				}
			}
			curSeg = h
			segProcessed = 0
			segCRC = 0
			if h.segLen == 0 {
				state = stateCRC
			} else {
				state = stateData
			}
		case stateData:
			if len(line) == 0 {
				continue
			}
			if err := decodeUnits(line, &bmap, unitsPerLine, lineDec[:]); err != nil {
				return nil, err
			}
			segCRC = crc16XMODEM(segCRC, lineDec[:])
			rem := curFile.origLen - curWritten
			toWrite := int64(decPerLine)
			if toWrite > rem {
				toWrite = rem
			}
			if toWrite > 0 {
				if extractData {
					curBuf.Write(lineDec[:toWrite])
				}
				curWritten += toWrite
			}
			segProcessed += decPerLine
			if segProcessed >= curSeg.segLen {
				state = stateCRC
			}
		case stateCRC:
			if len(line) == 0 {
				continue
			}
			if len(line) < 4 || len(line) >= encPerLine {
				return nil, fmt.Errorf("binscii: invalid CRC line length %d", len(line))
			}
			var crcDec [3]byte
			if err := decodeUnits(line[:4], &bmap, 1, crcDec[:]); err != nil {
				return nil, err
			}
			wantCRC := binary.LittleEndian.Uint16(crcDec[:2])
			if segCRC != wantCRC {
				return nil, fmt.Errorf("binscii: %s: data CRC mismatch (got 0x%04x, want 0x%04x)", curFile.name, segCRC, wantCRC)
			}
			if curWritten >= curFile.origLen {
				if err := flushCur(); err != nil {
					return nil, err
				}
			}
			state = stateNeutral
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("binscii: read error: %w", err)
	}
	if state != stateNeutral {
		return nil, fmt.Errorf("binscii: truncated segment")
	}
	if err := flushCur(); err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("binscii: no segments found")
	}
	return files, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 140 {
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
	lines := strings.Split(strings.ReplaceAll(string(buf), "\r\n", "\n"), "\n")
	for i := 0; i+2 < len(lines); i++ {
		ln := trimLeftJunk([]byte(lines[i]))
		if !bytes.HasPrefix(ln, []byte(segMarker)) {
			continue
		}
		h1 := trimLeftJunk([]byte(lines[i+1]))
		h2 := trimLeftJunk([]byte(lines[i+2]))
		bmap, err := buildAlphabet(h1)
		if err != nil {
			continue
		}
		if _, err := parseSegHeader2(h2, &bmap); err == nil {
			return format.ProbeResult{Confidence: format.ConfidenceExact}
		}
	}
	return format.ProbeResult{}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	files, err := decodeAll(r, size, false)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(files))
	for i, df := range files {
		out[i] = format.Entry{
			Name:    df.name,
			Size:    df.origLen,
			ModTime: df.modTime,
			Method:  "BinSCII",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	files, err := decodeAll(r, size, true)
	if err != nil {
		return err
	}
	for _, df := range files {
		if err := sink.WriteEntry(format.Entry{
			Name:    df.name,
			Size:    df.origLen,
			ModTime: df.modTime,
			Method:  "BinSCII",
		}, bytes.NewReader(df.data)); err != nil {
			return err
		}
	}
	return nil
}
