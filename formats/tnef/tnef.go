// Package tnef implements extraction for Microsoft Transport Neutral
// Encapsulation Format (TNEF / winmail.dat) email attachment containers.
package tnef

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	tnefSignature uint32 = 0x223e9f78
	lvlMessage    byte   = 0x01
	lvlAttachment byte   = 0x02

	attAttachTitle       uint32 = 0x00018010
	attAttachData        uint32 = 0x0006800f
	attAttachRenddata    uint32 = 0x00069002
	attAttachment        uint32 = 0x00069005
	attAttachModifyDate  uint32 = 0x00038013
	attMAPIProps         uint32 = 0x00069003
	attBody              uint32 = 0x0002800c

	mapiTypeString8   uint16 = 0x001e
	mapiTypeUnicode   uint16 = 0x001f
	mapiTypeBinary    uint16 = 0x0102
	mapiPropLongName  uint16 = 0x3707
	mapiPropShortName uint16 = 0x3704
	mapiPropBody      uint16 = 0x1000
	mapiPropBodyHTML  uint16 = 0x1013
	mapiPropRTFComp   uint16 = 0x1009
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Microsoft TNEF (winmail.dat) containers.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "tnef" }
func (f *Format) Name() string         { return "Microsoft TNEF (winmail.dat)" }
func (f *Format) Extensions() []string { return []string{"tnef", "dat"} }
func (f *Format) Headerless() bool     { return false }

type attachment struct {
	title    string
	longName string
	data     []byte
	hasData  bool
	modTime  time.Time
}

func tnefChecksum(b []byte) uint16 {
	var sum uint16
	for _, v := range b {
		sum += uint16(v)
	}
	return sum
}

func decodeUTF16LE(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	n := len(b) / 2
	u := make([]uint16, 0, n)
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i : i+2])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u))
}

func parseTNEFDate(b []byte) time.Time {
	if len(b) < 12 {
		return time.Time{}
	}
	yr := int(binary.LittleEndian.Uint16(b[0:2]))
	mo := time.Month(binary.LittleEndian.Uint16(b[2:4]))
	dy := int(binary.LittleEndian.Uint16(b[4:6]))
	hr := int(binary.LittleEndian.Uint16(b[6:8]))
	mn := int(binary.LittleEndian.Uint16(b[8:10]))
	sc := int(binary.LittleEndian.Uint16(b[10:12]))
	if yr < 1970 || yr > 2200 || mo < 1 || mo > 12 || dy < 1 || dy > 31 {
		return time.Time{}
	}
	return time.Date(yr, mo, dy, hr, mn, sc, 0, time.UTC)
}

func parseMAPIProps(data []byte, onProp func(propID, propType uint16, val []byte)) {
	if len(data) < 4 {
		return
	}
	count := int(binary.LittleEndian.Uint32(data[0:4]))
	p := 4
	for i := 0; i < count && p+4 <= len(data); i++ {
		propType := binary.LittleEndian.Uint16(data[p : p+2])
		propID := binary.LittleEndian.Uint16(data[p+2 : p+4])
		p += 4

		// Named property (>= 0x8000): skip GUID(16) + kind(4) + id/string.
		if propID >= 0x8000 {
			if p+20 > len(data) {
				return
			}
			kind := binary.LittleEndian.Uint32(data[p+16 : p+20])
			p += 20
			if kind == 0 {
				if p+4 > len(data) {
					return
				}
				p += 4
			} else if kind == 1 {
				if p+4 > len(data) {
					return
				}
				sLen := int(binary.LittleEndian.Uint32(data[p : p+4]))
				p += 4
				pad := (sLen + 3) &^ 3
				if sLen < 0 || p+pad > len(data) {
					return
				}
				p += pad
			} else {
				return
			}
		}

		isMulti := (propType & 0x1000) != 0
		baseType := propType &^ 0x1000
		numVals := 1
		if isMulti || baseType == mapiTypeString8 || baseType == mapiTypeUnicode || baseType == mapiTypeBinary || baseType == 0x000d {
			if p+4 > len(data) {
				return
			}
			numVals = int(binary.LittleEndian.Uint32(data[p : p+4]))
			p += 4
			if numVals < 0 || numVals > 10000 {
				return
			}
		}

		for v := 0; v < numVals; v++ {
			switch baseType {
			case 0x0002, 0x0003, 0x0004, 0x000a, 0x000b: // 2B/4B (padded to 4B)
				if p+4 > len(data) {
					return
				}
				p += 4
			case 0x0005, 0x0006, 0x0007, 0x0014, 0x0040: // 8B
				if p+8 > len(data) {
					return
				}
				p += 8
			case 0x0048: // CLSID 16B
				if p+16 > len(data) {
					return
				}
				p += 16
			case mapiTypeString8, mapiTypeUnicode, mapiTypeBinary, 0x000d:
				if p+4 > len(data) {
					return
				}
				vLen := int(binary.LittleEndian.Uint32(data[p : p+4]))
				p += 4
				pad := (vLen + 3) &^ 3
				if vLen < 0 || p+pad > len(data) {
					return
				}
				if v == 0 {
					onProp(propID, baseType, data[p:p+vLen])
				}
				p += pad
			default:
				return
			}
		}
	}
}

func parseArchive(r io.ReaderAt, size int64) ([]attachment, error) {
	if size < 6 {
		return nil, fmt.Errorf("tnef: file too short")
	}
	var hdr [6]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(hdr[0:4]) != tnefSignature {
		return nil, fmt.Errorf("tnef: invalid signature")
	}

	var atts []attachment
	var cur *attachment
	var bodyText, bodyHTML, bodyRTF []byte
	var attrCount int

	flushCur := func() {
		if cur != nil && cur.hasData {
			atts = append(atts, *cur)
		}
		cur = nil
	}

	pos := int64(6)
	for pos < size {
		if pos+11 > size {
			if attrCount > 0 {
				break
			}
			return nil, fmt.Errorf("tnef: truncated attribute header at %d", pos)
		}
		var ah [9]byte
		if _, err := r.ReadAt(ah[:], pos); err != nil {
			return nil, err
		}
		lvl := ah[0]
		if lvl != lvlMessage && lvl != lvlAttachment {
			if attrCount > 0 {
				break
			}
			return nil, fmt.Errorf("tnef: invalid attribute level 0x%02x at %d", lvl, pos)
		}
		attrID := binary.LittleEndian.Uint32(ah[1:5])
		attrLen := int64(binary.LittleEndian.Uint32(ah[5:9]))
		if attrLen < 0 || pos+9+attrLen+2 > size {
			return nil, fmt.Errorf("tnef: attribute length %d exceeds bounds at %d", attrLen, pos)
		}
		if _, err := archiveutil.CheckOutputSize(attrLen, 0); err != nil {
			return nil, fmt.Errorf("tnef: %w", err)
		}
		data, err := archiveutil.ReadSlice(r, size, pos+9, attrLen)
		if err != nil {
			return nil, err
		}
		var crcBuf [2]byte
		if _, err := r.ReadAt(crcBuf[:], pos+9+attrLen); err != nil {
			return nil, err
		}
		wantCRC := binary.LittleEndian.Uint16(crcBuf[:])
		if gotCRC := tnefChecksum(data); gotCRC != wantCRC {
			return nil, fmt.Errorf("tnef: attribute 0x%08x checksum mismatch (got 0x%04x, want 0x%04x)", attrID, gotCRC, wantCRC)
		}
		pos += 9 + attrLen + 2
		attrCount++

		if lvl == lvlAttachment {
			if attrID == attAttachRenddata || cur == nil {
				if attrID == attAttachRenddata {
					flushCur()
				}
				cur = &attachment{}
			}
			switch attrID {
			case attAttachTitle:
				s := string(bytes.TrimRight(data, "\x00"))
				cur.title = s
			case attAttachData:
				cur.data = data
				cur.hasData = true
			case attAttachModifyDate:
				cur.modTime = parseTNEFDate(data)
			case attAttachment:
				parseMAPIProps(data, func(propID, propType uint16, val []byte) {
					switch propID {
					case mapiPropLongName:
						if propType == mapiTypeUnicode {
							cur.longName = decodeUTF16LE(val)
						} else if propType == mapiTypeString8 {
							cur.longName = string(bytes.TrimRight(val, "\x00"))
						}
					case mapiPropShortName:
						if cur.title == "" {
							if propType == mapiTypeUnicode {
								cur.title = decodeUTF16LE(val)
							} else if propType == mapiTypeString8 {
								cur.title = string(bytes.TrimRight(val, "\x00"))
							}
						}
					}
				})
			}
		} else {
			switch attrID {
			case attBody:
				if len(data) > 0 && len(bodyText) == 0 {
					bodyText = bytes.TrimRight(data, "\x00")
				}
			case attMAPIProps:
				parseMAPIProps(data, func(propID, propType uint16, val []byte) {
					switch propID {
					case mapiPropBody:
						if len(bodyText) == 0 && len(val) > 0 {
							if propType == mapiTypeUnicode {
								bodyText = []byte(decodeUTF16LE(val))
							} else {
								bodyText = bytes.TrimRight(val, "\x00")
							}
						}
					case mapiPropBodyHTML:
						if len(bodyHTML) == 0 && len(val) > 0 {
							bodyHTML = bytes.TrimRight(val, "\x00")
						}
					case mapiPropRTFComp:
						if len(bodyRTF) == 0 && len(val) > 0 {
							bodyRTF = val
						}
					}
				})
			}
		}
	}
	flushCur()

	if attrCount == 0 {
		return nil, fmt.Errorf("tnef: no valid TNEF attributes")
	}
	// If message has no file attachments, surface message body (RTF/HTML/TXT) if present.
	if len(atts) == 0 {
		if len(bodyHTML) > 0 {
			atts = append(atts, attachment{title: "message.html", data: bodyHTML, hasData: true})
		} else if len(bodyText) > 0 {
			atts = append(atts, attachment{title: "message.txt", data: bodyText, hasData: true})
		} else if len(bodyRTF) > 0 {
			atts = append(atts, attachment{title: "message.rtf.lzfu", data: bodyRTF, hasData: true})
		}
	}

	// Normalize & disambiguate attachment names.
	seen := make(map[string]int)
	for i := range atts {
		rawName := atts[i].longName
		if rawName == "" {
			rawName = atts[i].title
		}
		name, err := archiveutil.CleanName([]byte(rawName))
		if err != nil || name == "" {
			name = fmt.Sprintf("attachment_%02d.bin", i+1)
		}
		low := strings.ToLower(name)
		if seen[low] > 0 {
			name = fmt.Sprintf("%02d_%s", i+1, name)
		}
		seen[low]++
		atts[i].title = name
	}
	return atts, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	atts, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(atts))
	for i, a := range atts {
		out[i] = format.Entry{
			Name:           a.title,
			Size:           int64(len(a.data)),
			CompressedSize: int64(len(a.data)),
			ModTime:        a.modTime,
			Method:         "TNEF",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	atts, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, a := range atts {
		if err := sink.WriteEntry(format.Entry{
			Name:           a.title,
			Size:           int64(len(a.data)),
			CompressedSize: int64(len(a.data)),
			ModTime:        a.modTime,
			Method:         "TNEF",
		}, bytes.NewReader(a.data)); err != nil {
			return err
		}
	}
	return nil
}
