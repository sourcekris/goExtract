package nar

import (
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements Nix Archive (.nar, "nix-archive-1") extraction.
type Format struct{}

func (f *Format) ID() string           { return "nar" }
func (f *Format) Name() string         { return "Nix Archive (NAR)" }
func (f *Format) Extensions() []string { return []string{"nar"} }
func (f *Format) Headerless() bool     { return false }

const (
	narMagic      = "nix-archive-1"
	maxTokenBytes = 1 << 20
	maxNestDepth  = 128
)

type narReader struct {
	r    io.ReaderAt
	size int64
	pos  int64
}

func pad8(n int64) int64 {
	if rem := n % 8; rem != 0 {
		return 8 - rem
	}
	return 0
}

func (nr *narReader) readLength() (int64, error) {
	if nr.pos+8 > nr.size {
		return 0, fmt.Errorf("nar: truncated length at %d", nr.pos)
	}
	var buf [8]byte
	if _, err := nr.r.ReadAt(buf[:], nr.pos); err != nil {
		return 0, err
	}
	nr.pos += 8
	v := binary.LittleEndian.Uint64(buf[:])
	if v > uint64(nr.size-nr.pos) {
		return 0, fmt.Errorf("nar: string length %d exceeds remaining %d bytes", v, nr.size-nr.pos)
	}
	return int64(v), nil
}

func (nr *narReader) readString() (string, error) {
	n, err := nr.readLength()
	if err != nil {
		return "", err
	}
	if n > maxTokenBytes {
		return "", fmt.Errorf("nar: token length %d exceeds limit", n)
	}
	pad := pad8(n)
	if nr.pos+n+pad > nr.size {
		return "", fmt.Errorf("nar: truncated string at %d", nr.pos)
	}
	buf := make([]byte, int(n))
	if n > 0 {
		if _, err := nr.r.ReadAt(buf, nr.pos); err != nil {
			return "", err
		}
	}
	if pad > 0 {
		var pbuf [8]byte
		if _, err := nr.r.ReadAt(pbuf[:pad], nr.pos+n); err != nil {
			return "", err
		}
		for i := int64(0); i < pad; i++ {
			if pbuf[i] != 0 {
				return "", fmt.Errorf("nar: non-zero padding byte at %d", nr.pos+n+i)
			}
		}
	}
	nr.pos += n + pad
	return string(buf), nil
}

func (nr *narReader) expect(want string) error {
	got, err := nr.readString()
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("nar: expected %q, got %q", want, got)
	}
	return nil
}

func (nr *narReader) skipBlob() (dataOff int64, dataLen int64, err error) {
	n, err := nr.readLength()
	if err != nil {
		return 0, 0, err
	}
	pad := pad8(n)
	if nr.pos+n+pad > nr.size {
		return 0, 0, fmt.Errorf("nar: truncated contents blob at %d", nr.pos)
	}
	dataOff = nr.pos
	if pad > 0 {
		var pbuf [8]byte
		if _, err := nr.r.ReadAt(pbuf[:pad], nr.pos+n); err != nil {
			return 0, 0, err
		}
		for i := int64(0); i < pad; i++ {
			if pbuf[i] != 0 {
				return 0, 0, fmt.Errorf("nar: non-zero blob padding byte")
			}
		}
	}
	nr.pos += n + pad
	return dataOff, n, nil
}

type narMember struct {
	entry      format.Entry
	dataOffset int64
}

func derivedRootName(origName string) string {
	if origName != "" {
		low := strings.ToLower(origName)
		if strings.HasSuffix(low, ".nar") && len(origName) > 4 {
			return origName[:len(origName)-4]
		}
		return origName + ".out"
	}
	return "output"
}

func parseNAR(r io.ReaderAt, size int64, origName string) ([]narMember, error) {
	if size < 24 {
		return nil, fmt.Errorf("nar: archive too small (%d bytes)", size)
	}
	nr := &narReader{r: r, size: size}
	if err := nr.expect(narMagic); err != nil {
		return nil, err
	}

	var members []narMember
	var parseNode func(curPath string, depth int) error
	parseNode = func(curPath string, depth int) error {
		if depth > maxNestDepth {
			return fmt.Errorf("nar: directory depth exceeds limit")
		}
		if err := nr.expect("("); err != nil {
			return err
		}
		if err := nr.expect("type"); err != nil {
			return err
		}
		typ, err := nr.readString()
		if err != nil {
			return err
		}
		switch typ {
		case "regular":
			tok, err := nr.readString()
			if err != nil {
				return err
			}
			if tok == "executable" {
				if err := nr.expect(""); err != nil {
					return err
				}
				tok, err = nr.readString()
				if err != nil {
					return err
				}
			}
			if tok != "contents" {
				return fmt.Errorf("nar: expected \"contents\", got %q", tok)
			}
			dataOff, dataLen, err := nr.skipBlob()
			if err != nil {
				return err
			}
			if err := nr.expect(")"); err != nil {
				return err
			}
			name := curPath
			if name == "" {
				name = derivedRootName(origName)
			}
			members = append(members, narMember{
				entry: format.Entry{
					Name:           name,
					Size:           dataLen,
					CompressedSize: dataLen,
					Method:         "Store",
				},
				dataOffset: dataOff,
			})
			return nil

		case "directory":
			hasChildren := false
			for {
				tok, err := nr.readString()
				if err != nil {
					return err
				}
				if tok == ")" {
					break
				}
				if tok != "entry" {
					return fmt.Errorf("nar: expected \"entry\" or \")\", got %q", tok)
				}
				hasChildren = true
				if err := nr.expect("("); err != nil {
					return err
				}
				if err := nr.expect("name"); err != nil {
					return err
				}
				rawName, err := nr.readString()
				if err != nil {
					return err
				}
				if strings.ContainsAny(rawName, "/\\") || rawName == "" || rawName == "." || rawName == ".." {
					return fmt.Errorf("nar: invalid entry name %q", rawName)
				}
				cleanPart, err := archiveutil.CleanName([]byte(rawName))
				if err != nil {
					return fmt.Errorf("nar: invalid entry name %q: %w", rawName, err)
				}
				if err := nr.expect("node"); err != nil {
					return err
				}
				childPath := cleanPart
				if curPath != "" {
					childPath = path.Join(curPath, cleanPart)
				}
				if err := parseNode(childPath, depth+1); err != nil {
					return err
				}
				if err := nr.expect(")"); err != nil {
					return err
				}
			}
			if !hasChildren && curPath != "" {
				members = append(members, narMember{
					entry: format.Entry{
						Name:   curPath,
						Method: "Dir",
						IsDir:  true,
					},
				})
			}
			return nil

		case "symlink":
			if err := nr.expect("target"); err != nil {
				return err
			}
			if _, err := nr.readString(); err != nil {
				return err
			}
			if err := nr.expect(")"); err != nil {
				return err
			}
			// Safely skip symlinks.
			return nil

		default:
			return fmt.Errorf("nar: unknown node type %q", typ)
		}
	}

	if err := parseNode("", 0); err != nil {
		return nil, err
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 24 {
		return format.ProbeResult{}
	}
	var hdr [24]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if binary.LittleEndian.Uint64(hdr[0:8]) != uint64(len(narMagic)) {
		return format.ProbeResult{}
	}
	if string(hdr[8:21]) != narMagic || hdr[21] != 0 || hdr[22] != 0 || hdr[23] != 0 {
		return format.ProbeResult{}
	}
	if _, err := parseNAR(r, size, ""); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "nix-archive-1",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseNAR(r, size, opts.OriginalName)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(members))
	for _, m := range members {
		entries = append(entries, m.entry)
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, err := parseNAR(r, size, opts.OriginalName)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.entry.IsDir {
			if err := sink.WriteEntry(m.entry, nil); err != nil {
				return err
			}
			continue
		}
		sr := io.NewSectionReader(r, m.dataOffset, m.entry.Size)
		if err := sink.WriteEntry(m.entry, sr); err != nil {
			return err
		}
	}
	return nil
}
