// Package tpk implements extraction for Thomas Haukap's TPK archives
// (-TK0- stored, -TK1- LZHUF/LH1 compressed).
package tpk

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for TPK archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "tpk" }
func (f *Format) Name() string         { return "TPK Archive" }
func (f *Format) Extensions() []string { return []string{"tpk"} }
func (f *Format) Headerless() bool     { return false }

type tpkMember struct {
	name     string
	method   string
	dataPos  int64
	compSize int64
	origSize int64
	modTime  time.Time
}

func isTPKMethod(b []byte) bool {
	return len(b) >= 5 && b[0] == '-' && b[1] == 'T' && b[2] == 'K' && (b[3] == '0' || b[3] == '1') && b[4] == '-'
}

func parseArchive(r io.ReaderAt, size int64) ([]tpkMember, error) {
	if size < 24 {
		return nil, fmt.Errorf("tpk: file too short")
	}
	pos := int64(0)
	var members []tpkMember

	for pos < size {
		var lead [2]byte
		if _, err := r.ReadAt(lead[:], pos); err != nil {
			if len(members) > 0 {
				break
			}
			return nil, err
		}
		totalHdrSize := int64(lead[0])
		if totalHdrSize == 0 {
			break // standard LHA-style NUL terminator
		}
		// TPK stores total header size including the 2 leading bytes.
		if totalHdrSize < 22 || pos+totalHdrSize > size {
			if len(members) > 0 {
				break
			}
			return nil, fmt.Errorf("tpk: invalid header size %d at %d", totalHdrSize, pos)
		}
		wantSum := lead[1]
		bodyLen := int(totalHdrSize - 2)
		body := make([]byte, bodyLen)
		if _, err := r.ReadAt(body, pos+2); err != nil {
			return nil, err
		}
		if !isTPKMethod(body[0:5]) {
			if len(members) > 0 {
				break
			}
			return nil, fmt.Errorf("tpk: invalid method %q", string(body[0:5]))
		}
		var sum byte
		for _, b := range body {
			sum += b
		}
		if sum != wantSum {
			if len(members) > 0 {
				break
			}
			return nil, fmt.Errorf("tpk: header checksum mismatch (got 0x%02x, want 0x%02x)", sum, wantSum)
		}

		compSize := int64(binary.LittleEndian.Uint32(body[5:9]))
		origSize := int64(binary.LittleEndian.Uint32(body[9:13]))
		dosDateTime := binary.LittleEndian.Uint32(body[13:17])
		// body[17:19] DOS attributes / header level
		nameArea := body[19:]

		// TPK filename layout: NUL-terminated filename followed by NUL-terminated dirname.
		nulIdx := bytes.IndexByte(nameArea, 0)
		var fn, dn string
		if nulIdx < 0 {
			fn = string(nameArea)
		} else {
			fn = string(nameArea[:nulIdx])
			rest := nameArea[nulIdx+1:]
			if nul2 := bytes.IndexByte(rest, 0); nul2 >= 0 {
				dn = string(rest[:nul2])
			} else {
				dn = string(rest)
			}
		}
		dn = strings.TrimRight(strings.ReplaceAll(dn, `\`, "/"), "/")
		dn = strings.TrimLeft(dn, "/")
		fn = strings.ReplaceAll(fn, `\`, "/")
		fullName := fn
		if dn != "" {
			if fn != "" {
				fullName = dn + "/" + fn
			} else {
				fullName = dn
			}
		}
		if fullName == "" {
			fullName = fmt.Sprintf("member_%03d.bin", len(members))
		}

		dataPos := pos + totalHdrSize
		if dataPos+compSize > size {
			return nil, fmt.Errorf("tpk: member %q data out of bounds", fullName)
		}
		if _, err := archiveutil.CheckOutputSize(origSize, 0); err != nil {
			return nil, fmt.Errorf("tpk: %w", err)
		}

		members = append(members, tpkMember{
			name:     fullName,
			method:   string(body[0:5]),
			dataPos:  dataPos,
			compSize: compSize,
			origSize: origSize,
			modTime:  archtime.FromDOS(dosDateTime),
		})
		pos = dataPos + compSize
	}

	if len(members) == 0 {
		return nil, fmt.Errorf("tpk: no members found")
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "TPK",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         m.method,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		raw, err := archiveutil.ReadSlice(r, size, m.dataPos, m.compSize)
		if err != nil {
			return fmt.Errorf("tpk: read %q: %w", m.name, err)
		}
		var out []byte
		switch m.method {
		case "-TK0-":
			out = raw
		case "-TK1-":
			if len(raw) < 4 {
				return fmt.Errorf("tpk: member %q truncated -TK1- stream", m.name)
			}
			lzhOrig := int64(binary.LittleEndian.Uint32(raw[0:4]))
			if lzhOrig != m.origSize {
				return fmt.Errorf("tpk: member %q -TK1- size mismatch (%d != %d)", m.name, lzhOrig, m.origSize)
			}
			capHint, err := archiveutil.CheckOutputSize(m.origSize, 0)
			if err != nil {
				return fmt.Errorf("tpk: member %q: %w", m.name, err)
			}
			var buf bytes.Buffer
			buf.Grow(capHint)
			if err := lzhuf.DecodeLH1(bytes.NewReader(raw[4:]), &buf, m.origSize); err != nil {
				return fmt.Errorf("tpk: decompress %q: %w", m.name, err)
			}
			if int64(buf.Len()) != m.origSize {
				return fmt.Errorf("tpk: member %q decoded %d bytes, want %d", m.name, buf.Len(), m.origSize)
			}
			out = buf.Bytes()
		default:
			return fmt.Errorf("tpk: unsupported method %q", m.method)
		}

		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           int64(len(out)),
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         m.method,
		}, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}
