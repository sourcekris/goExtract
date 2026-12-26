package packit

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	hdrSize        = 94
	maxMembers     = 4096
	maxHuffNodes   = 513
	maxHuffDepth   = 64
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Classic Macintosh PackIt (.pit) archives,
// supporting both uncompressed ("PMag") and static binary Huffman ("PMa4") members.
type Format struct{}

func (f *Format) ID() string           { return "packit" }
func (f *Format) Name() string         { return "Macintosh PackIt" }
func (f *Format) Extensions() []string { return []string{"pit"} }
func (f *Format) Headerless() bool     { return false }

type huffNode struct {
	isLeaf bool
	val    byte
	left   int
	right  int
}

// exactMSBReader reads MSB-first bits directly from r one byte at a time so
// BytesConsumed() reports the exact ceiling byte count with zero read-ahead.
type exactMSBReader struct {
	r         io.Reader
	cur       byte
	nbits     int
	bytesRead int64
}

func (b *exactMSBReader) readBit() (uint8, error) {
	if b.nbits == 0 {
		var tmp [1]byte
		n, err := b.r.Read(tmp[:])
		if n == 0 {
			if err == nil {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		b.cur = tmp[0]
		b.nbits = 8
		b.bytesRead++
	}
	b.nbits--
	return (b.cur >> uint(b.nbits)) & 1, nil
}

func (b *exactMSBReader) readByteBits() (byte, error) {
	var v byte
	for i := 0; i < 8; i++ {
		bit, err := b.readBit()
		if err != nil {
			return 0, err
		}
		v = (v << 1) | bit
	}
	return v, nil
}

// HuffmanReader decodes a pre-order binary Huffman stream (used by PackIt "PMa4"
// and Classic StuffIt Method 3).
type HuffmanReader struct {
	br    exactMSBReader
	nodes []huffNode
	root  int
}

// NewHuffmanReader parses the pre-order binary Huffman tree from r and returns
// a streaming decoder. It never reads ahead past the byte containing the last
// decoded bit, so BytesConsumed() is exact.
func NewHuffmanReader(r io.Reader) (*HuffmanReader, error) {
	hr := &HuffmanReader{
		br:    exactMSBReader{r: r},
		nodes: make([]huffNode, 0, 64),
	}
	root, err := hr.readNode(0)
	if err != nil {
		return nil, fmt.Errorf("packit: read huffman tree: %w", err)
	}
	hr.root = root
	return hr, nil
}

func (hr *HuffmanReader) readNode(depth int) (int, error) {
	if depth > maxHuffDepth {
		return 0, errors.New("huffman tree depth limit exceeded")
	}
	if len(hr.nodes) >= maxHuffNodes {
		return 0, errors.New("huffman tree node limit exceeded")
	}
	bit, err := hr.br.readBit()
	if err != nil {
		return 0, err
	}
	idx := len(hr.nodes)
	hr.nodes = append(hr.nodes, huffNode{})
	if bit == 1 {
		v, err := hr.br.readByteBits()
		if err != nil {
			return 0, err
		}
		hr.nodes[idx] = huffNode{isLeaf: true, val: v}
		return idx, nil
	}
	left, err := hr.readNode(depth + 1)
	if err != nil {
		return 0, err
	}
	right, err := hr.readNode(depth + 1)
	if err != nil {
		return 0, err
	}
	hr.nodes[idx] = huffNode{left: left, right: right}
	return idx, nil
}

func (hr *HuffmanReader) Read(p []byte) (int, error) {
	for i := range p {
		nodeIdx := hr.root
		for !hr.nodes[nodeIdx].isLeaf {
			bit, err := hr.br.readBit()
			if err != nil {
				if i > 0 {
					return i, nil
				}
				return 0, err
			}
			if bit == 0 {
				nodeIdx = hr.nodes[nodeIdx].left
			} else {
				nodeIdx = hr.nodes[nodeIdx].right
			}
		}
		p[i] = hr.nodes[nodeIdx].val
	}
	return len(p), nil
}

// BytesConsumed returns the exact number of input bytes read from the underlying
// reader so far (including the partial byte containing the last decoded bit).
func (hr *HuffmanReader) BytesConsumed() int64 {
	return hr.br.bytesRead
}

// DecodeHuffman decompresses expectedLen bytes from a PackIt / StuffIt Method 3
// pre-order binary Huffman stream.
func DecodeHuffman(r io.Reader, expectedLen int64) ([]byte, error) {
	if expectedLen == 0 {
		return []byte{}, nil
	}
	out, err := archiveutil.AllocOutput(expectedLen)
	if err != nil {
		return nil, err
	}
	hr, err := NewHuffmanReader(r)
	if err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(hr, out); err != nil {
		return nil, fmt.Errorf("packit: huffman decode: %w", err)
	}
	return out, nil
}

type pitMember struct {
	name      string
	method    string
	compressed bool
	modTime   time.Time
	dataLen   int64
	rsrcLen   int64
	forkCRC   uint16
	data      []byte
	rsrc      []byte
}

func parseHeaderBytes(hdr []byte) (name string, dataLen, rsrcLen int64, modTime time.Time, err error) {
	if len(hdr) < hdrSize {
		return "", 0, 0, time.Time{}, errors.New("packit: truncated header")
	}
	wantCRC := binary.BigEndian.Uint16(hdr[92:94])
	gotCRC := crc16.ChecksumXMODEM(hdr[:92])
	if gotCRC != wantCRC {
		return "", 0, 0, time.Time{}, fmt.Errorf("packit: header CRC-16 mismatch (expected %04X, got %04X)", wantCRC, gotCRC)
	}
	nameLen := int(hdr[0])
	if nameLen < 1 || nameLen > 63 {
		return "", 0, 0, time.Time{}, fmt.Errorf("packit: invalid filename length %d", nameLen)
	}
	name = strings.TrimSpace(string(bytes.TrimRight(hdr[1:1+nameLen], "\x00")))
	if name == "" {
		name = "packit.out"
	}
	dataLen = int64(binary.BigEndian.Uint32(hdr[76:80]))
	rsrcLen = int64(binary.BigEndian.Uint32(hdr[80:84]))
	modTime = archtime.FromMac1904(binary.BigEndian.Uint32(hdr[88:92]))
	if _, err := archiveutil.CheckOutputSize(dataLen+rsrcLen, 0); err != nil {
		return "", 0, 0, time.Time{}, fmt.Errorf("packit: %w", err)
	}
	return name, dataLen, rsrcLen, modTime, nil
}

func parseFirstHeader(r io.ReaderAt, size int64) (variant string, err error) {
	if size < 4+hdrSize {
		return "", errors.New("packit: file too small")
	}
	var sig [4]byte
	if _, err := r.ReadAt(sig[:], 0); err != nil {
		return "", err
	}
	var dec io.Reader
	switch string(sig[:]) {
	case "PMag":
		variant = "Store"
		dec = io.NewSectionReader(r, 4, size-4)
	case "PMa4":
		variant = "Huffman"
		// Bound tree + 94-byte header read to keep Probe fast and bounded.
		lim := size - 4
		if lim > 4096 {
			lim = 4096
		}
		hr, err := NewHuffmanReader(io.NewSectionReader(r, 4, lim))
		if err != nil {
			return "", err
		}
		dec = hr
	default:
		return "", fmt.Errorf("packit: unknown signature %q", string(sig[:]))
	}

	var hdr [hdrSize]byte
	if _, err := io.ReadFull(dec, hdr[:]); err != nil {
		return "", err
	}
	if _, _, _, _, err := parseHeaderBytes(hdr[:]); err != nil {
		return "", err
	}
	return variant, nil
}

func parseMembers(r io.ReaderAt, size int64, decodeData bool) ([]pitMember, error) {
	if size < 4 {
		return nil, errors.New("packit: file too small")
	}
	var out []pitMember
	pos := int64(0)

	for pos+4 <= size && len(out) < maxMembers {
		var sig [4]byte
		if _, err := r.ReadAt(sig[:], pos); err != nil {
			return nil, err
		}
		s := string(sig[:])
		if s == "PEnd" {
			break
		}
		if s == "PMa5" || s == "PMa6" {
			return nil, errors.New("packit: encrypted archive member not supported")
		}
		if s != "PMag" && s != "PMa4" {
			if len(out) == 0 {
				return nil, fmt.Errorf("packit: unexpected marker %q at offset %d", s, pos)
			}
			// Trailing padding after final member without explicit PEnd.
			break
		}
		pos += 4

		if s == "PMag" {
			if pos+hdrSize > size {
				return nil, errors.New("packit: truncated uncompressed header")
			}
			var hdr [hdrSize]byte
			if _, err := r.ReadAt(hdr[:], pos); err != nil {
				return nil, err
			}
			name, dataLen, rsrcLen, modTime, err := parseHeaderBytes(hdr[:])
			if err != nil {
				return nil, err
			}
			pos += hdrSize
			if pos+dataLen+rsrcLen+2 > size {
				return nil, fmt.Errorf("packit: member %q truncated", name)
			}
			m := pitMember{
				name:    name,
				method:  "Store",
				modTime: modTime,
				dataLen: dataLen,
				rsrcLen: rsrcLen,
			}
			if decodeData {
				dataBuf, err := archiveutil.AllocOutput(dataLen)
				if err != nil {
					return nil, err
				}
				if dataLen > 0 {
					if _, err := r.ReadAt(dataBuf, pos); err != nil {
						return nil, err
					}
				}
				rsrcBuf, err := archiveutil.AllocOutput(rsrcLen)
				if err != nil {
					return nil, err
				}
				if rsrcLen > 0 {
					if _, err := r.ReadAt(rsrcBuf, pos+dataLen); err != nil {
						return nil, err
					}
				}
				var crcBuf [2]byte
				if _, err := r.ReadAt(crcBuf[:], pos+dataLen+rsrcLen); err != nil {
					return nil, err
				}
				wantCRC := binary.BigEndian.Uint16(crcBuf[:])
				gotCRC := crc16.UpdateXMODEM(crc16.ChecksumXMODEM(dataBuf), rsrcBuf)
				if gotCRC != wantCRC {
					return nil, fmt.Errorf("packit: member %q fork CRC-16 mismatch (expected %04X, got %04X)", name, wantCRC, gotCRC)
				}
				m.forkCRC = wantCRC
				m.data = dataBuf
				m.rsrc = rsrcBuf
			}
			pos += dataLen + rsrcLen + 2
			out = append(out, m)
			continue
		}

		// "PMa4": Huffman-compressed member (must stream through entire member to find next offset).
		hr, err := NewHuffmanReader(io.NewSectionReader(r, pos, size-pos))
		if err != nil {
			return nil, err
		}
		var hdr [hdrSize]byte
		if _, err := io.ReadFull(hr, hdr[:]); err != nil {
			return nil, fmt.Errorf("packit: decode header: %w", err)
		}
		name, dataLen, rsrcLen, modTime, err := parseHeaderBytes(hdr[:])
		if err != nil {
			return nil, err
		}
		m := pitMember{
			name:       name,
			method:     "Huffman",
			compressed: true,
			modTime:    modTime,
			dataLen:    dataLen,
			rsrcLen:    rsrcLen,
		}
		if decodeData {
			dataBuf, err := archiveutil.AllocOutput(dataLen)
			if err != nil {
				return nil, err
			}
			if dataLen > 0 {
				if _, err := io.ReadFull(hr, dataBuf); err != nil {
					return nil, fmt.Errorf("packit: decode data fork %q: %w", name, err)
				}
			}
			rsrcBuf, err := archiveutil.AllocOutput(rsrcLen)
			if err != nil {
				return nil, err
			}
			if rsrcLen > 0 {
				if _, err := io.ReadFull(hr, rsrcBuf); err != nil {
					return nil, fmt.Errorf("packit: decode resource fork %q: %w", name, err)
				}
			}
			var crcBuf [2]byte
			if _, err := io.ReadFull(hr, crcBuf[:]); err != nil {
				return nil, fmt.Errorf("packit: decode fork CRC %q: %w", name, err)
			}
			wantCRC := binary.BigEndian.Uint16(crcBuf[:])
			gotCRC := crc16.UpdateXMODEM(crc16.ChecksumXMODEM(dataBuf), rsrcBuf)
			if gotCRC != wantCRC {
				return nil, fmt.Errorf("packit: member %q fork CRC-16 mismatch (expected %04X, got %04X)", name, wantCRC, gotCRC)
			}
			m.forkCRC = wantCRC
			m.data = dataBuf
			m.rsrc = rsrcBuf
		} else {
			if _, err := io.CopyN(io.Discard, hr, dataLen+rsrcLen+2); err != nil {
				return nil, fmt.Errorf("packit: skip compressed member %q: %w", name, err)
			}
		}
		pos += hr.BytesConsumed()
		out = append(out, m)
	}

	if len(out) == 0 {
		return nil, errors.New("packit: no archive members found")
	}
	return out, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	variant, err := parseFirstHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseMembers(r, size, false)
	if err != nil {
		return nil, err
	}
	var out []format.Entry
	for _, m := range members {
		compSize := m.dataLen
		if m.compressed {
			compSize = -1
		}
		if m.dataLen > 0 || m.rsrcLen == 0 {
			out = append(out, format.Entry{
				Name:           m.name,
				Size:           m.dataLen,
				CompressedSize: compSize,
				ModTime:        m.modTime,
				Method:         m.method,
			})
		}
		if m.rsrcLen > 0 {
			rComp := m.rsrcLen
			if m.compressed {
				rComp = -1
			}
			out = append(out, format.Entry{
				Name:           m.name + ".rsrc",
				Size:           m.rsrcLen,
				CompressedSize: rComp,
				ModTime:        m.modTime,
				Method:         m.method + " (rsrc)",
			})
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseMembers(r, size, true)
	if err != nil {
		return err
	}
	for _, m := range members {
		compSize := m.dataLen
		if m.compressed {
			compSize = -1
		}
		if m.dataLen > 0 || m.rsrcLen == 0 {
			entry := format.Entry{
				Name:           m.name,
				Size:           m.dataLen,
				CompressedSize: compSize,
				ModTime:        m.modTime,
				Method:         m.method,
				CRC:            uint32(m.forkCRC),
				HasCRC:         m.rsrcLen == 0,
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(m.data)); err != nil {
				return err
			}
		}
		if m.rsrcLen > 0 {
			rComp := m.rsrcLen
			if m.compressed {
				rComp = -1
			}
			entry := format.Entry{
				Name:           m.name + ".rsrc",
				Size:           m.rsrcLen,
				CompressedSize: rComp,
				ModTime:        m.modTime,
				Method:         m.method + " (rsrc)",
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(m.rsrc)); err != nil {
				return err
			}
		}
	}
	return nil
}
