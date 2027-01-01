// Package cwf implements native extraction for Crescent Software's
// The Compression Workshop (.cwf / "FSJr") archive format (Fred Sexton Jr., 1992),
// supporting Store (indicator 0) and 9..13-bit 256-code block-shuffled LZW
// (indicator 13) as well as SELFEXT.EXE self-extracting archives.
package cwf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic          = "FSJr"
	methodStored   = 0
	methodLZW      = 13
	dictMaxCodes   = 8192
	dictStartCode  = 256
	blockCodeCount = 256
	maxMembers     = 65536
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for The Compression Workshop (.cwf) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "cwf" }
func (f *Format) Name() string         { return "The Compression Workshop" }
func (f *Format) Extensions() []string { return []string{"cwf", "pck"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name     string
	method   byte
	origSize int64
	compSize int64
	modTime  time.Time
	dataOff  int64
}

func dosDateTime(dosDate, dosTime uint16) time.Time {
	if dosDate == 0 && dosTime == 0 {
		return time.Time{}
	}
	year := int((dosDate>>9)&0x7F) + 1980
	month := time.Month((dosDate >> 5) & 0x0F)
	day := int(dosDate & 0x1F)
	hour := int((dosTime >> 11) & 0x1F)
	minute := int((dosTime >> 5) & 0x3F)
	second := int(dosTime&0x1F) * 2
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59 {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, minute, second, 0, time.UTC)
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < 6+14 {
		return nil, fmt.Errorf("cwf: file too short (%d bytes)", size)
	}
	var head [6]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[0:4]) != magic {
		return nil, fmt.Errorf("cwf: invalid magic %q", string(head[0:4]))
	}
	commentLen := int64(binary.LittleEndian.Uint16(head[4:6]))
	off := int64(6) + commentLen
	if off+14 > size {
		return nil, fmt.Errorf("cwf: comment length %d exceeds archive size %d", commentLen, size)
	}

	var members []member
	var hdr [26]byte
	for len(members) < maxMembers {
		rem := size - off
		if rem < 14 {
			return nil, fmt.Errorf("cwf: truncated member header at %d", off)
		}
		readLen := int64(len(hdr))
		if rem < readLen {
			readLen = rem
		}
		if _, err := r.ReadAt(hdr[:readLen], off); err != nil && err != io.EOF {
			return nil, err
		}

		nxtHdr := int64(binary.LittleEndian.Uint32(hdr[0:4]))
		dosTime := binary.LittleEndian.Uint16(hdr[4:6])
		dosDate := binary.LittleEndian.Uint16(hdr[6:8])
		origSize := int64(binary.LittleEndian.Uint32(hdr[8:12]))

		if _, err := archiveutil.CheckOutputSize(origSize, 0); err != nil {
			return nil, fmt.Errorf("cwf: invalid member size at %d: %w", off, err)
		}

		// DOS filename is NUL-terminated within 13 bytes (1..12 ASCII chars + NUL).
		nameFieldMax := 13
		if int(readLen)-12 < nameFieldMax {
			nameFieldMax = int(readLen) - 12
		}
		nul := bytes.IndexByte(hdr[12:12+nameFieldMax], 0)
		if nul <= 0 || nul > 12 {
			return nil, fmt.Errorf("cwf: invalid filename length at %d", off)
		}
		rawName := hdr[12 : 12+nul]
		for _, c := range rawName {
			if c < 0x20 || c > 0x7E {
				return nil, fmt.Errorf("cwf: non-printable filename byte 0x%02x at %d", c, off)
			}
		}
		cleanName, err := archiveutil.CleanName(rawName)
		if err != nil {
			return nil, fmt.Errorf("cwf: invalid filename at %d: %w", off, err)
		}

		cmpIdx := 12 + nul + 1
		if int64(cmpIdx) >= readLen {
			return nil, fmt.Errorf("cwf: missing compression indicator at %d", off)
		}
		method := hdr[cmpIdx]
		if method != methodStored && method != methodLZW {
			return nil, fmt.Errorf("cwf: unknown compression indicator %d at %d", method, off)
		}

		dataOff := off + int64(cmpIdx) + 1
		var endOff int64
		if nxtHdr == 0 {
			endOff = size
		} else {
			if nxtHdr <= dataOff || nxtHdr >= size {
				return nil, fmt.Errorf("cwf: invalid next header offset %d at %d", nxtHdr, off)
			}
			endOff = nxtHdr
		}

		compSize := endOff - dataOff
		if method == methodStored {
			if origSize > compSize {
				return nil, fmt.Errorf("cwf: stored member %q truncated (%d > %d)", cleanName, origSize, compSize)
			}
			// Distinguish real CWF archives from CWPackArray blobs which also start with "FSJr".
			if nxtHdr != 0 && origSize != compSize {
				return nil, fmt.Errorf("cwf: stored member %q size mismatch (%d != %d)", cleanName, origSize, compSize)
			}
		} else if origSize > 0 && compSize == 0 {
			return nil, fmt.Errorf("cwf: compressed member %q has empty payload", cleanName)
		}

		members = append(members, member{
			name:     cleanName,
			method:   method,
			origSize: origSize,
			compSize: compSize,
			modTime:  dosDateTime(dosDate, dosTime),
			dataOff:  dataOff,
		})

		if nxtHdr == 0 {
			break
		}
		off = nxtHdr
	}

	if len(members) == 0 {
		return nil, fmt.Errorf("cwf: archive contains no members")
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	members, err := parseArchive(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "CWF",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(members))
	for _, m := range members {
		methName := "Store"
		if m.method == methodLZW {
			methName = "LZW"
		}
		entries = append(entries, format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         methName,
		})
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.origSize > 0 {
			if _, err := archiveutil.CheckOutputSize(m.origSize, 0); err != nil {
				return fmt.Errorf("cwf: %s: %w", m.name, err)
			}
		}

		var out []byte
		if m.method == methodStored {
			if m.origSize > 0 {
				out, err = archiveutil.ReadSlice(r, size, m.dataOff, m.origSize)
				if err != nil {
					return fmt.Errorf("cwf: %s: %w", m.name, err)
				}
			}
		} else {
			raw, err := archiveutil.ReadSlice(r, size, m.dataOff, m.compSize)
			if err != nil {
				return fmt.Errorf("cwf: %s: %w", m.name, err)
			}
			out, err = decompressCWLZW(raw, int(m.origSize))
			if err != nil {
				return fmt.Errorf("cwf: %s: %w", m.name, err)
			}
		}

		methName := "Store"
		if m.method == methodLZW {
			methName = "LZW"
		}
		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(out)),
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         methName,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}

// unshuffleBlock unpacks 256 LSB-first bit-packed codes of width bits (9..13)
// from src into dst, matching Fred Sexton Jr.'s DCMPMACS.INC unshfl9..unshfl13.
func unshuffleBlock(src []byte, bits int, dst *[blockCodeCount]uint16) {
	var padded [420]byte
	copy(padded[:], src)
	mask := uint32((1 << uint(bits)) - 1)
	bitPos := 0
	for i := 0; i < blockCodeCount; i++ {
		bp := bitPos >> 3
		sh := uint(bitPos & 7)
		val := uint32(padded[bp]) | (uint32(padded[bp+1]) << 8) | (uint32(padded[bp+2]) << 16)
		dst[i] = uint16((val >> sh) & mask)
		bitPos += bits
	}
}

// decompressCWLZW decodes a Compression Workshop LZW stream (FDCPMAIN.ASM).
func decompressCWLZW(src []byte, origSize int) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	out, err := archiveutil.AllocOutput(int64(origSize))
	if err != nil {
		return nil, err
	}

	var prefix [dictMaxCodes]uint16
	var suffix [dictMaxCodes]byte
	var stack [dictMaxCodes]uint16
	var codes [blockCodeCount]uint16

	for i := 0; i < 256; i++ {
		suffix[i] = byte(i)
	}

	tLoc := dictStartCode
	srcPos := 0
	outPos := 0

	for outPos < origSize {
		var bits, nbytes int
		switch {
		case tLoc >= 4096:
			bits, nbytes = 13, 416
		case tLoc >= 2048:
			bits, nbytes = 12, 384
		case tLoc >= 1024:
			bits, nbytes = 11, 352
		case tLoc >= 512:
			bits, nbytes = 10, 320
		default:
			bits, nbytes = 9, 288
		}

		if srcPos >= len(src) {
			return nil, fmt.Errorf("unexpected EOF in LZW stream at %d/%d", outPos, origSize)
		}
		end := srcPos + nbytes
		if end > len(src) {
			end = len(src)
		}
		unshuffleBlock(src[srcPos:end], bits, &codes)
		srcPos = end

		for i := 0; i < blockCodeCount && outPos < origSize; i++ {
			code := codes[i]
			if int(code) >= dictMaxCodes || (code >= 256 && int(code) >= tLoc) {
				return nil, fmt.Errorf("invalid LZW code %d (tLoc=%d)", code, tLoc)
			}
			prefix[tLoc] = code

			if code < 256 {
				if tLoc > dictStartCode {
					suffix[tLoc-1] = byte(code)
				}
				out[outPos] = byte(code)
				outPos++
			} else {
				sp := 0
				c := code
				for c > 255 {
					if sp >= dictMaxCodes-1 {
						return nil, fmt.Errorf("LZW dictionary cycle at code %d", code)
					}
					stack[sp] = c
					sp++
					c = prefix[c]
				}
				if tLoc > dictStartCode {
					suffix[tLoc-1] = byte(c)
				}
				stack[sp] = c
				sp++

				for sp > 0 && outPos < origSize {
					sp--
					out[outPos] = suffix[stack[sp]]
					outPos++
				}
			}

			tLoc++
			if tLoc == dictMaxCodes {
				tLoc = dictStartCode
			}
		}
	}
	return out, nil
}
