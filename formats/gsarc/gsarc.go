package gsarc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements NoGate PAK and SEA ARC (GSARCPAK) archive extraction,
// supporting ARC methods 1..9, NoGate PAK methods 10 (Crushed) & 11 (Distilled),
// and NoGate PAK 0xFE extended path records.
type Format struct{}

func (f *Format) ID() string           { return "gsarc" }
func (f *Format) Name() string         { return "NoGate PAK / ARC (GSARCPAK)" }
func (f *Format) Extensions() []string { return []string{"pak", "arc"} }
func (f *Format) Headerless() bool     { return false }

type arcMember struct {
	name       string
	method     byte
	packedSize int64
	origSize   int64
	modTime    time.Time
	crc16      uint16
	dataOffset int64
	isDir      bool
	topLevel   bool
}

type parsedArchive struct {
	members   []arcMember
	isPAK     bool
	foundEOA  bool
	afterEOA  int64
}

func methodLabel(m byte) string {
	switch m {
	case 1:
		return "Store (old)"
	case 2:
		return "Store"
	case 3:
		return "Packed (RLE90)"
	case 4:
		return "Squeezed"
	case 5:
		return "Crunched-5"
	case 6:
		return "Crunched-6"
	case 7:
		return "Crunched-7"
	case 8:
		return "Crunched-8 (LZW)"
	case 9:
		return "Squashed (LZW13)"
	case 10:
		return "Crushed (PAK-M10)"
	case 11:
		return "Distilled (PAK-M11)"
	default:
		return fmt.Sprintf("Method %d", m)
	}
}

func parseArchive(r io.ReaderAt, size int64) (*parsedArchive, error) {
	if size < 25 {
		return nil, fmt.Errorf("gsarc: archive too small (%d bytes)", size)
	}

	arc := &parsedArchive{}
	var dirStack []string
	var topLevelIndices []int
	var pos int64

	for pos < size {
		var lead [2]byte
		if _, err := r.ReadAt(lead[:], pos); err != nil {
			if len(arc.members) == 0 {
				return nil, err
			}
			break
		}
		if lead[0] != 0x1a {
			if len(arc.members) == 0 {
				return nil, fmt.Errorf("gsarc: missing 0x1A header marker at offset %d", pos)
			}
			return nil, fmt.Errorf("gsarc: unexpected byte 0x%02x at offset %d (expected 0x1A)", lead[0], pos)
		}

		method := lead[1]
		if method == 0x00 {
			arc.foundEOA = true
			arc.afterEOA = pos + 2
			break
		}
		// ARC 6 subdirectory end marker.
		if method == 0x1f {
			if len(dirStack) == 0 {
				break
			}
			dirStack = dirStack[:len(dirStack)-1]
			pos += 2
			continue
		}

		// Standard ARC / PAK member header (25 bytes for method 1, 29 bytes otherwise).
		hdrLen := int64(29)
		if method == 1 {
			hdrLen = 25
		}
		if pos+hdrLen > size {
			return nil, fmt.Errorf("gsarc: truncated member header at offset %d", pos)
		}
		var hdr [29]byte
		if _, err := r.ReadAt(hdr[:hdrLen], pos); err != nil {
			return nil, err
		}

		// Skip ARC informational/comment subrecords (methods 20..29).
		if method >= 0x14 && method <= 0x1d {
			skipLen := int64(binary.LittleEndian.Uint32(hdr[15:19]))
			if pos+hdrLen+skipLen > size {
				return nil, fmt.Errorf("gsarc: info record exceeds bounds at offset %d", pos)
			}
			pos += hdrLen + skipLen
			continue
		}

		// ARC 6 subdirectory entry (0x1e) or supported file methods (1..11).
		isDir := method == 0x1e
		if !isDir && (method < 1 || method > 11) {
			return nil, fmt.Errorf("gsarc: unsupported ARC/PAK method 0x%02x at offset %d", method, pos)
		}
		if method == 10 || method == 11 {
			arc.isPAK = true
		}

		// Parse 13-byte NUL-terminated filename.
		rawName := hdr[2:15]
		nul := bytes.IndexByte(rawName, 0)
		if nul < 0 {
			nul = 12
		}
		fnBytes := rawName[:nul]
		fnBytes = bytes.TrimRight(fnBytes, " ")
		if len(fnBytes) == 0 {
			return nil, fmt.Errorf("gsarc: empty filename at offset %d", pos)
		}
		cleanFn := make([]byte, 0, len(fnBytes))
		for _, c := range fnBytes {
			if c == 0x0d && len(fnBytes) > 1 {
				// Some historical BBS/Atari ARC tools embedded a stray CR in filenames.
				cleanFn = append(cleanFn, '_')
				continue
			}
			if c < 0x20 || c > 0x7e {
				return nil, fmt.Errorf("gsarc: non-printable filename byte 0x%02x at offset %d", c, pos)
			}
			cleanFn = append(cleanFn, c)
		}
		name := string(cleanFn)

		packed := int64(binary.LittleEndian.Uint32(hdr[15:19]))
		dosDate := binary.LittleEndian.Uint16(hdr[19:21])
		dosTime := binary.LittleEndian.Uint16(hdr[21:23])
		crcVal := binary.LittleEndian.Uint16(hdr[23:25])

		orig := packed
		if method != 1 {
			orig = int64(binary.LittleEndian.Uint32(hdr[25:29]))
		}
		if (method == 1 || method == 2) && packed != orig {
			return nil, fmt.Errorf("gsarc: stored member %q size mismatch (%d != %d)", name, packed, orig)
		}

		dataOff := pos + hdrLen
		if isDir {
			full := name
			if len(dirStack) > 0 {
				full = strings.Join(dirStack, "/") + "/" + name
			}
			dirStack = append(dirStack, name)
			arc.members = append(arc.members, arcMember{
				name:    full,
				method:  method,
				modTime: archtime.FromDOSParts(dosDate, dosTime),
				isDir:   true,
			})
			pos = dataOff
			continue
		}

		if dataOff+packed > size {
			return nil, fmt.Errorf("gsarc: member %q data exceeds archive bounds", name)
		}

		full := name
		topLevel := len(dirStack) == 0
		if !topLevel {
			full = strings.Join(dirStack, "/") + "/" + name
		}

		idx := len(arc.members)
		arc.members = append(arc.members, arcMember{
			name:       full,
			method:     method,
			packedSize: packed,
			origSize:   orig,
			modTime:    archtime.FromDOSParts(dosDate, dosTime),
			crc16:      crcVal,
			dataOffset: dataOff,
			topLevel:   topLevel,
		})
		if topLevel {
			topLevelIndices = append(topLevelIndices, idx)
		}
		pos = dataOff + packed
	}

	if len(arc.members) == 0 {
		return nil, fmt.Errorf("gsarc: no members found")
	}

	// Parse optional NoGate PAK 0xFE extended record trailer (paths, remarks, security).
	if arc.foundEOA && arc.afterEOA+2 <= size {
		p := arc.afterEOA
		var tag [2]byte
		if _, err := r.ReadAt(tag[:], p); err == nil && tag[0] == 0xfe && tag[1] <= 4 {
			arc.isPAK = true
			for p+2 <= size {
				if _, err := r.ReadAt(tag[:], p); err != nil || tag[0] != 0xfe {
					break
				}
				recType := tag[1]
				if recType == 0 {
					break
				}
				if p+8 > size {
					break
				}
				var rh [6]byte
				if _, err := r.ReadAt(rh[:], p+2); err != nil {
					break
				}
				fileNum := int(binary.LittleEndian.Uint16(rh[0:2]))
				dlen := int64(binary.LittleEndian.Uint32(rh[2:6]))
				if p+8+dlen > size {
					break
				}
				if recType == 2 && fileNum >= 1 && fileNum <= len(topLevelIndices) && dlen > 0 && dlen <= 512 {
					pbuf := make([]byte, dlen)
					if _, err := r.ReadAt(pbuf, p+8); err == nil {
						if nul := bytes.IndexByte(pbuf, 0); nul >= 0 {
							pbuf = pbuf[:nul]
						}
						dir := strings.ReplaceAll(string(pbuf), "\\", "/")
						dir = strings.Trim(dir, "/")
						if dir != "" {
							mi := topLevelIndices[fileNum-1]
							arc.members[mi].name = dir + "/" + arc.members[mi].name
						}
					}
				}
				p += 8 + dlen
			}
		}
	}

	return arc, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	arc, err := parseArchive(r, size)
	if err != nil || len(arc.members) == 0 {
		return format.ProbeResult{}
	}
	variant := "ARC"
	if arc.isPAK {
		variant = "PAK"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(arc.members))
	for i, m := range arc.members {
		method := methodLabel(m.method)
		if m.isDir {
			method = "Dir"
		}
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.packedSize,
			ModTime:        m.modTime,
			IsDir:          m.isDir,
			Method:         method,
			CRC:            uint32(m.crc16),
			HasCRC:         !m.isDir,
		}
	}
	return out, nil
}

// DecodeARCMethod decompresses a single SEA ARC / NoGate PAK payload (methods 1..11)
// using the same codecs shared by ARC, PAK, and Acorn Spark archives.
func DecodeARCMethod(method byte, r io.Reader, origLen int64) ([]byte, error) {
	if _, err := archiveutil.CheckOutputSize(origLen, 0); err != nil {
		return nil, err
	}
	switch method {
	case 1, 2:
		raw, err := archiveutil.AllocOutput(origLen)
		if err != nil {
			return nil, err
		}
		if origLen > 0 {
			if _, err := io.ReadFull(r, raw); err != nil {
				return nil, err
			}
		}
		return raw, nil
	case 3:
		return decodeRLE90(r, origLen)
	case 4:
		return decodeSqueezed(r, origLen)
	case 5:
		return decodeCrunched567(r, origLen, false, false)
	case 6:
		return decodeCrunched567(r, origLen, true, false)
	case 7:
		return decodeCrunched567(r, origLen, true, true)
	case 8:
		return decodeCrunched8(r, origLen)
	case 9:
		return decodeSquashed9(r, origLen)
	case 10:
		return decodeCrushed10(r, origLen)
	case 11:
		return decodeDistilled11(r, origLen)
	default:
		return nil, fmt.Errorf("unsupported ARC compression method %d", method)
	}
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arc, err := parseArchive(r, size)
	if err != nil {
		return err
	}

	for _, m := range arc.members {
		if m.isDir {
			entry := format.Entry{
				Name:    m.name,
				ModTime: m.modTime,
				IsDir:   true,
				Method:  "Dir",
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}

		sr := io.NewSectionReader(r, m.dataOffset, m.packedSize)
		raw, err := DecodeARCMethod(m.method, sr, m.origSize)
		if err != nil {
			return fmt.Errorf("gsarc: decompress %q (%s): %w", m.name, methodLabel(m.method), err)
		}

		if int64(len(raw)) != m.origSize {
			return fmt.Errorf("gsarc: size mismatch for %q (got %d, want %d)", m.name, len(raw), m.origSize)
		}
		if gotCRC := crc16.ChecksumARC(raw); gotCRC != m.crc16 {
			return fmt.Errorf("gsarc: CRC-16 mismatch for %q (expected %04X, got %04X)", m.name, m.crc16, gotCRC)
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(raw)),
			CompressedSize: m.packedSize,
			ModTime:        m.modTime,
			Method:         methodLabel(m.method),
			CRC:            uint32(m.crc16),
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}

	return nil
}
