package lynx

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	maxBasicHeader = 1024
	sectorSize     = 254
	maxEntries     = 4096
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Commodore 64/128 Will Corley Lynx (.lnx)
// multi-file archives (254-byte sector-aligned directory & data blocks).
type Format struct{}

func (f *Format) ID() string           { return "lynx" }
func (f *Format) Name() string         { return "Commodore 64 Lynx" }
func (f *Format) Extensions() []string { return []string{"lnx"} }
func (f *Format) Headerless() bool     { return false }

type lynxEntry struct {
	name       string
	cbmType    string
	offset     int64
	length     int64
	allocBytes int64
}

func cbmTypeName(t byte) (string, bool) {
	switch t {
	case 'P':
		return "PRG", true
	case 'S':
		return "SEQ", true
	case 'U':
		return "USR", true
	case 'R':
		return "REL", true
	case 'D':
		return "DEL", true
	default:
		return "", false
	}
}

func cleanPETSCII(raw []byte) string {
	// Trim trailing shifted spaces (0xA0) and normal spaces.
	raw = bytes.TrimRight(raw, "\xa0 ")
	out := make([]byte, 0, len(raw))
	for _, b := range raw {
		switch {
		case b == '/' || b == '\\' || b == ':' || b == '*' || b == '?' || b == '"' || b == '<' || b == '>' || b == '|':
			// C64 Lynx is a flat filesystem; sanitize path-separator/host-illegal chars.
			out = append(out, '_')
		case b >= 0x20 && b <= 0x7E:
			out = append(out, b)
		case b >= 0xC1 && b <= 0xDA:
			// PETSCII shifted A-Z -> ASCII a-z
			out = append(out, b-0xC1+'a')
		case b == 0xA0:
			out = append(out, ' ')
		default:
			out = append(out, '_')
		}
	}
	s := strings.TrimSpace(string(out))
	if s == "" {
		return "unnamed"
	}
	return s
}

type crScanner struct {
	buf []byte
	pos int
}

func (s *crScanner) readLine() ([]byte, error) {
	if s.pos >= len(s.buf) {
		return nil, io.ErrUnexpectedEOF
	}
	idx := bytes.IndexByte(s.buf[s.pos:], '\r')
	if idx < 0 {
		return nil, io.ErrUnexpectedEOF
	}
	line := s.buf[s.pos : s.pos+idx]
	s.pos += idx + 1
	return line, nil
}

func parseUintField(b []byte) (int, error) {
	s := strings.TrimSpace(string(b))
	if s == "" {
		return 0, errors.New("empty integer field")
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid integer %q", s)
	}
	return v, nil
}

func parseArchive(r io.ReaderAt, size int64) (variant string, entries []lynxEntry, err error) {
	if size < 32 {
		return "", nil, errors.New("lynx: file too small")
	}
	probeLen := size
	if probeLen > maxBasicHeader {
		probeLen = maxBasicHeader
	}
	head := make([]byte, int(probeLen))
	if _, err := r.ReadAt(head, 0); err != nil {
		return "", nil, err
	}

	// Skip optional C64 BASIC stub terminated by 00 00 00 0D.
	hdrStart := int64(0)
	if idx := bytes.Index(head, []byte{0x00, 0x00, 0x00, 0x0D}); idx >= 0 {
		hdrStart = int64(idx + 4)
	}

	// Parse first two CR-terminated lines to determine blkCount, signature, and fileCount.
	firstChunkLen := size - hdrStart
	if firstChunkLen > 256 {
		firstChunkLen = 256
	}
	if firstChunkLen <= 0 {
		return "", nil, errors.New("lynx: truncated header")
	}
	firstBuf := make([]byte, int(firstChunkLen))
	if _, err := r.ReadAt(firstBuf, hdrStart); err != nil {
		return "", nil, err
	}

	sc := crScanner{buf: firstBuf}
	line1, err := sc.readLine()
	if err != nil {
		return "", nil, errors.New("lynx: missing header line")
	}
	// Format: " <blkCount>  <signature containing LYNX>"
	l1 := strings.TrimLeft(string(line1), " ")
	spIdx := strings.IndexByte(l1, ' ')
	if spIdx <= 0 {
		return "", nil, errors.New("lynx: malformed block count line")
	}
	blkCount, err := strconv.Atoi(l1[:spIdx])
	if err != nil || blkCount < 1 || blkCount > 4096 {
		return "", nil, errors.New("lynx: invalid header block count")
	}
	sigPart := strings.TrimSpace(l1[spIdx:])
	if !strings.Contains(strings.ToUpper(sigPart), "LYNX") {
		return "", nil, errors.New("lynx: missing LYNX signature")
	}

	headerEnd := int64(blkCount) * sectorSize
	if headerEnd > size || headerEnd <= hdrStart {
		return "", nil, errors.New("lynx: directory blocks exceed file size")
	}

	// Now read the full directory region [hdrStart, headerEnd).
	dirBuf := make([]byte, int(headerEnd-hdrStart))
	if _, err := r.ReadAt(dirBuf, hdrStart); err != nil {
		return "", nil, err
	}
	sc = crScanner{buf: dirBuf}
	if _, err := sc.readLine(); err != nil {
		return "", nil, err
	}
	fcountLine, err := sc.readLine()
	if err != nil {
		return "", nil, errors.New("lynx: missing file count")
	}
	fileCount, err := parseUintField(fcountLine)
	if err != nil || fileCount < 1 || fileCount > maxEntries {
		return "", nil, fmt.Errorf("lynx: invalid file count %d", fileCount)
	}

	archivePos := headerEnd
	entries = make([]lynxEntry, 0, fileCount)

	for i := 0; i < fileCount; i++ {
		rawName, err := sc.readLine()
		if err != nil || len(rawName) > 16 {
			return "", nil, fmt.Errorf("lynx: invalid filename for entry #%d", i)
		}
		name := cleanPETSCII(rawName)

		blkLine, err := sc.readLine()
		if err != nil {
			return "", nil, fmt.Errorf("lynx: missing block count for %q", name)
		}
		blocks, err := parseUintField(blkLine)
		if err != nil {
			return "", nil, fmt.Errorf("lynx: invalid block count for %q", name)
		}

		typeLine, err := sc.readLine()
		if err != nil || len(typeLine) == 0 {
			return "", nil, fmt.Errorf("lynx: missing file type for %q", name)
		}
		typeChar := strings.TrimSpace(string(typeLine))
		if len(typeChar) != 1 {
			return "", nil, fmt.Errorf("lynx: invalid file type %q for %q", typeChar, name)
		}
		cbmType, ok := cbmTypeName(typeChar[0])
		if !ok {
			return "", nil, fmt.Errorf("lynx: unknown CBM file type %q for %q", typeChar, name)
		}

		isLast := i == fileCount-1
		var lastBytes int
		lbOmitted := false
		if typeChar[0] == 'R' {
			// REL file: first line is record length, skip side sectors, next line is last block bytes.
			recLine, err := sc.readLine()
			if err != nil {
				return "", nil, fmt.Errorf("lynx: missing REL record length for %q", name)
			}
			if _, err := parseUintField(recLine); err != nil {
				return "", nil, fmt.Errorf("lynx: invalid REL record length for %q", name)
			}
			sideSectors := (blocks + 119) / 121
			if sideSectors <= 0 || blocks < 121*sideSectors-119 || blocks > 121*sideSectors {
				return "", nil, fmt.Errorf("lynx: invalid REL side sector count for %q", name)
			}
			blocks -= sideSectors
			archivePos += int64(sideSectors) * sectorSize

			lbLine, err := sc.readLine()
			if err != nil {
				if isLast {
					lastBytes = 255
					lbOmitted = true
				} else {
					return "", nil, fmt.Errorf("lynx: missing REL byte count for %q", name)
				}
			} else {
				lastBytes, err = parseUintField(lbLine)
				if err != nil {
					if isLast {
						lastBytes = 255
						lbOmitted = true
					} else {
						return "", nil, fmt.Errorf("lynx: invalid REL byte count for %q", name)
					}
				}
			}
		} else {
			lbLine, err := sc.readLine()
			if err != nil {
				if isLast {
					lastBytes = 255
					lbOmitted = true
				} else {
					return "", nil, fmt.Errorf("lynx: missing last-block byte count for %q", name)
				}
			} else {
				lastBytes, err = parseUintField(lbLine)
				if err != nil {
					if isLast {
						// LYNX IX omits the final entry's last-block count when it fills the
						// sector, leaving leftover disk buffer text in the directory block.
						lastBytes = 255
						lbOmitted = true
					} else {
						return "", nil, fmt.Errorf("lynx: invalid last-block byte count for %q", name)
					}
				}
			}
		}

		var length int64
		if blocks == 0 {
			if lastBytes != 0 {
				return "", nil, fmt.Errorf("lynx: zero-block entry %q has non-zero length %d", name, lastBytes)
			}
			length = 0
		} else {
			if lastBytes < 2 || lastBytes > 255 {
				return "", nil, fmt.Errorf("lynx: invalid last-block count %d for %q", lastBytes, name)
			}
			length = int64(blocks)*sectorSize - 255 + int64(lastBytes)
			if lbOmitted && archivePos+length > size && size >= archivePos+int64(blocks-1)*sectorSize {
				length = size - archivePos
			}
		}

		if _, err := archiveutil.CheckOutputSize(length, 0); err != nil {
			return "", nil, fmt.Errorf("lynx: %w", err)
		}
		if archivePos+length > size {
			return "", nil, fmt.Errorf("lynx: entry %q data out of bounds", name)
		}

		entries = append(entries, lynxEntry{
			name:       name,
			cbmType:    cbmType,
			offset:     archivePos,
			length:     length,
			allocBytes: int64(blocks) * sectorSize,
		})
		archivePos += int64(blocks) * sectorSize
	}

	return sigPart, entries, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	sig, ents, err := parseArchive(r, size)
	if err != nil || len(ents) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    sig,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	_, ents, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(ents))
	for i, e := range ents {
		out[i] = format.Entry{
			Name:           e.name,
			Size:           e.length,
			CompressedSize: e.length,
			Method:         "Store (" + e.cbmType + ")",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	_, ents, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, e := range ents {
		data, err := archiveutil.ReadSlice(r, size, e.offset, e.length)
		if err != nil {
			return fmt.Errorf("lynx: entry %q: %w", e.name, err)
		}
		entry := format.Entry{
			Name:           e.name,
			Size:           e.length,
			CompressedSize: e.length,
			Method:         "Store (" + e.cbmType + ")",
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
