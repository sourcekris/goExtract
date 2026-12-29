package xar

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"compress/zlib"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"hash"
	"io"
	"path"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/lzma"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements Extensible Archive (.xar / macOS .pkg) extraction.
type Format struct{}

func (f *Format) ID() string           { return "xar" }
func (f *Format) Name() string         { return "XAR Archive" }
func (f *Format) Extensions() []string { return []string{"xar", "pkg"} }
func (f *Format) Headerless() bool     { return false }

const (
	xarMagic      = "xar!"
	minHeaderSize = 28
	maxTOCBytes   = 64 << 20
)

type xmlXAR struct {
	TOC xmlTOC `xml:"toc"`
}

type xmlTOC struct {
	Files []xmlFile `xml:"file"`
}

type xmlFile struct {
	Name  string    `xml:"name"`
	Type  string    `xml:"type"`
	MTime string    `xml:"mtime"`
	Data  *xmlData  `xml:"data"`
	Files []xmlFile `xml:"file"`
}

type xmlData struct {
	Length            int64        `xml:"length"`
	Offset            int64        `xml:"offset"`
	Size              int64        `xml:"size"`
	Encoding          xmlEncoding  `xml:"encoding"`
	ExtractedChecksum *xmlChecksum `xml:"extracted-checksum"`
	ArchivedChecksum  *xmlChecksum `xml:"archived-checksum"`
}

type xmlEncoding struct {
	Style string `xml:"style,attr"`
}

type xmlChecksum struct {
	Style string `xml:"style,attr"`
	Value string `xml:",chardata"`
}

type xarMember struct {
	entry     format.Entry
	offset    int64
	compSize  int64
	encoding  string
	hashStyle string
	hashHex   string
}

func parseHeader(r io.ReaderAt, size int64) (headerSize int64, tocComp int64, tocUncomp int64, version uint16, err error) {
	if size < minHeaderSize {
		return 0, 0, 0, 0, fmt.Errorf("xar: archive too small (%d bytes)", size)
	}
	var hdr [minHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return 0, 0, 0, 0, fmt.Errorf("xar: read header: %w", err)
	}
	if string(hdr[0:4]) != xarMagic {
		return 0, 0, 0, 0, fmt.Errorf("xar: invalid magic")
	}
	hsz := binary.BigEndian.Uint16(hdr[4:6])
	ver := binary.BigEndian.Uint16(hdr[6:8])
	cLen := binary.BigEndian.Uint64(hdr[8:16])
	uLen := binary.BigEndian.Uint64(hdr[16:24])
	if hsz < minHeaderSize || ver != 1 {
		return 0, 0, 0, 0, fmt.Errorf("xar: unsupported header size %d or version %d", hsz, ver)
	}
	if cLen == 0 || cLen > maxTOCBytes || uLen > maxTOCBytes {
		return 0, 0, 0, 0, fmt.Errorf("xar: unreasonable TOC size (%d/%d)", cLen, uLen)
	}
	if int64(hsz)+int64(cLen) > size {
		return 0, 0, 0, 0, fmt.Errorf("xar: TOC exceeds archive size")
	}
	return int64(hsz), int64(cLen), int64(uLen), ver, nil
}

func parseTOC(r io.ReaderAt, size int64) ([]xarMember, error) {
	headerSize, tocComp, tocUncomp, _, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	tocRaw, err := archiveutil.ReadSlice(r, size, headerSize, tocComp)
	if err != nil {
		return nil, fmt.Errorf("xar: read TOC: %w", err)
	}
	zr, err := zlib.NewReader(bytes.NewReader(tocRaw))
	if err != nil {
		return nil, fmt.Errorf("xar: zlib open TOC: %w", err)
	}
	defer zr.Close()

	limit := int64(maxTOCBytes)
	if tocUncomp > 0 && tocUncomp < limit {
		limit = tocUncomp
	}
	tocXML, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, fmt.Errorf("xar: decompress TOC: %w", err)
	}
	if int64(len(tocXML)) > maxTOCBytes {
		return nil, fmt.Errorf("xar: decompressed TOC exceeds safety limit")
	}

	var doc xmlXAR
	if err := xml.Unmarshal(tocXML, &doc); err != nil {
		return nil, fmt.Errorf("xar: parse XML TOC: %w", err)
	}

	heapStart := headerSize + tocComp
	var members []xarMember
	var walk func(prefix string, files []xmlFile, depth int) error
	walk = func(prefix string, files []xmlFile, depth int) error {
		if depth > 128 {
			return fmt.Errorf("xar: directory nesting exceeds safety limit")
		}
		for _, xf := range files {
			cleanPart, err := archiveutil.CleanName([]byte(xf.Name))
			if err != nil {
				continue
			}
			fullPath := cleanPart
			if prefix != "" {
				fullPath = path.Join(prefix, cleanPart)
			}
			var mtime time.Time
			if xf.MTime != "" {
				if t, err := time.Parse(time.RFC3339, xf.MTime); err == nil {
					mtime = t.UTC()
				}
			}
			typ := strings.ToLower(strings.TrimSpace(xf.Type))
			switch typ {
			case "directory":
				members = append(members, xarMember{
					entry: format.Entry{
						Name:    fullPath,
						ModTime: mtime,
						Method:  "Dir",
						IsDir:   true,
					},
				})
				if err := walk(fullPath, xf.Files, depth+1); err != nil {
					return err
				}
			case "file", "":
				if xf.Data == nil {
					members = append(members, xarMember{
						entry: format.Entry{
							Name:    fullPath,
							Size:    0,
							ModTime: mtime,
							Method:  "Store",
						},
					})
					continue
				}
				if xf.Data.Offset < 0 || xf.Data.Length < 0 || xf.Data.Size < 0 {
					return fmt.Errorf("xar: negative offset/size for %q", fullPath)
				}
				absOff := heapStart + xf.Data.Offset
				if absOff < heapStart || absOff > size || xf.Data.Length > size-absOff {
					return fmt.Errorf("xar: member %q exceeds archive heap", fullPath)
				}
				enc := strings.ToLower(strings.TrimSpace(xf.Data.Encoding.Style))
				method := encodingName(enc)
				var hStyle, hVal string
				if xf.Data.ExtractedChecksum != nil {
					hStyle = strings.ToLower(strings.TrimSpace(xf.Data.ExtractedChecksum.Style))
					hVal = strings.ToLower(strings.TrimSpace(xf.Data.ExtractedChecksum.Value))
				}
				members = append(members, xarMember{
					entry: format.Entry{
						Name:           fullPath,
						Size:           xf.Data.Size,
						CompressedSize: xf.Data.Length,
						ModTime:        mtime,
						Method:         method,
					},
					offset:    absOff,
					compSize:  xf.Data.Length,
					encoding:  enc,
					hashStyle: hStyle,
					hashHex:   hVal,
				})
			default:
				// Safely skip symlinks, hardlinks, FIFOs, devices.
				continue
			}
		}
		return nil
	}
	if err := walk("", doc.TOC.Files, 0); err != nil {
		return nil, err
	}
	return members, nil
}

func encodingName(style string) string {
	switch style {
	case "", "application/octet-stream":
		return "Store"
	case "application/x-gzip":
		return "zlib"
	case "application/x-bzip2":
		return "bzip2"
	case "application/x-lzma":
		return "LZMA"
	default:
		return style
	}
}

func decodeMemberData(raw []byte, encoding string, declaredSize int64) ([]byte, error) {
	if _, err := archiveutil.CheckOutputSize(declaredSize, archiveutil.DefaultMaxMemberBytes); err != nil {
		return nil, err
	}
	switch encoding {
	case "", "application/octet-stream":
		return raw, nil
	case "application/x-gzip":
		// Per XAR specification, application/x-gzip uses raw zlib framing;
		// also tolerate standard gzip streams starting with 0x1F 0x8B.
		if len(raw) >= 2 && raw[0] == 0x1F && raw[1] == 0x8B {
			gr, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				return nil, fmt.Errorf("xar: gzip open: %w", err)
			}
			defer gr.Close()
			return readBounded(gr)
		}
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("xar: zlib open: %w", err)
		}
		defer zr.Close()
		return readBounded(zr)
	case "application/x-bzip2":
		return readBounded(bzip2.NewReader(bytes.NewReader(raw)))
	case "application/x-lzma":
		if len(raw) >= 6 && bytes.Equal(raw[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}) {
			xr, err := lzma.NewXZReader(bytes.NewReader(raw))
			if err != nil {
				return nil, fmt.Errorf("xar: xz open: %w", err)
			}
			return readBounded(xr)
		}
		return lzma.DecodeAlone(bytes.NewReader(raw), archiveutil.DefaultMaxMemberBytes)
	default:
		return nil, fmt.Errorf("xar: unsupported encoding %q", encoding)
	}
}

func readBounded(r io.Reader) ([]byte, error) {
	out, err := io.ReadAll(io.LimitReader(r, archiveutil.DefaultMaxMemberBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > archiveutil.DefaultMaxMemberBytes {
		return nil, archiveutil.ErrSizeLimitExceeded
	}
	return out, nil
}

func verifyChecksum(data []byte, style, wantHex string) error {
	if style == "" || wantHex == "" {
		return nil
	}
	var h hash.Hash
	switch style {
	case "sha1", "sha-1":
		h = sha1.New()
	case "md5":
		h = md5.New()
	case "sha256", "sha-256":
		h = sha256.New()
	case "sha512", "sha-512":
		h = sha512.New()
	default:
		return nil
	}
	h.Write(data)
	got := hex.EncodeToString(h.Sum(nil))
	if got != wantHex {
		return fmt.Errorf("xar: %s checksum mismatch (got %s, want %s)", style, got, wantHex)
	}
	return nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, _, _, _, err := parseHeader(r, size); err != nil {
		return format.ProbeResult{}
	}
	if _, err := parseTOC(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "XAR v1",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseTOC(r, size)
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
	members, err := parseTOC(r, size)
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
		if m.compSize == 0 && m.entry.Size == 0 {
			if err := sink.WriteEntry(m.entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		raw, err := archiveutil.ReadSlice(r, size, m.offset, m.compSize)
		if err != nil {
			return fmt.Errorf("xar: read %s: %w", m.entry.Name, err)
		}
		dec, err := decodeMemberData(raw, m.encoding, m.entry.Size)
		if err != nil {
			return fmt.Errorf("xar: decode %s: %w", m.entry.Name, err)
		}
		if err := verifyChecksum(dec, m.hashStyle, m.hashHex); err != nil {
			return fmt.Errorf("xar: %s: %w", m.entry.Name, err)
		}
		entry := m.entry
		entry.Size = int64(len(dec))
		if err := sink.WriteEntry(entry, bytes.NewReader(dec)); err != nil {
			return err
		}
	}
	return nil
}
