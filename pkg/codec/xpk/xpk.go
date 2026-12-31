// Package xpk implements the Amiga XPK ("XPKF") chunked compression container
// and 45+ sub-codecs with header/chunk XOR checksums, recursion guards, and
// stateful cross-chunk context.
package xpk

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
)

const (
	magic             = "XPKF"
	maxRecursionLevel = 4
)

// SubCodec decodes a single XPK chunk into dst (of length rawChunkSize).
// prev holds already-decoded output bytes preceding this chunk; state is a
// per-stream pointer preserved across chunks.
type SubCodec func(fourcc string, chunk, dst, prev []byte, state *any, recursion int) error

var (
	regMu     sync.RWMutex
	subCodecs = map[string]SubCodec{}
)

// RegisterSubCodec registers a 4-byte XPK sub-codec handler.
func RegisterSubCodec(fourcc string, fn SubCodec) {
	regMu.Lock()
	subCodecs[fourcc] = fn
	regMu.Unlock()
}

// HasSubCodec reports whether fourcc is a supported XPK sub-codec.
func HasSubCodec(fourcc string) bool {
	regMu.RLock()
	_, ok := subCodecs[fourcc]
	regMu.RUnlock()
	return ok
}

// Header describes a parsed XPKF container header.
type Header struct {
	Type        string
	PackedSize  uint32 // total file span = PackedSize + 8
	RawSize     uint32
	HeaderSize  uint32
	LongHeaders bool
	Encrypted   bool
	Initial16   [16]byte
}

func xorCheck(b []byte) bool {
	var x byte
	for _, v := range b {
		x ^= v
	}
	return x == 0
}

func chunkXORCheck(b []byte, want uint16) bool {
	var t0, t1 byte
	for i, v := range b {
		if (i & 1) == 0 {
			t0 ^= v
		} else {
			t1 ^= v
		}
	}
	return (uint16(t0)<<8)|uint16(t1) == want
}

func isPrintableFourCC(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func parseHeaderBytes(head []byte, totalSize int64) (Header, error) {
	if totalSize < 44 || len(head) < 36 {
		return Header{}, fmt.Errorf("xpk: file too short")
	}
	if string(head[0:4]) != magic {
		return Header{}, fmt.Errorf("xpk: invalid magic")
	}
	if !xorCheck(head[0:36]) {
		return Header{}, fmt.Errorf("xpk: header checksum mismatch")
	}
	if !isPrintableFourCC(head[8:12]) {
		return Header{}, fmt.Errorf("xpk: non-ASCII sub-codec type")
	}
	packedSize := binary.BigEndian.Uint32(head[4:8])
	typ := string(head[8:12])
	rawSize := binary.BigEndian.Uint32(head[12:16])
	if packedSize == 0 || rawSize == 0 {
		return Header{}, fmt.Errorf("xpk: zero size in header")
	}
	if int64(packedSize)+8 > totalSize {
		return Header{}, fmt.Errorf("xpk: truncated stream (%d + 8 > %d)", packedSize, totalSize)
	}
	if _, err := archiveutil.CheckOutputSize(int64(rawSize), 0); err != nil {
		return Header{}, err
	}
	flags := head[32]
	hdrSize := uint32(36)
	if (flags & 4) != 0 {
		if len(head) < 38 || totalSize < 38 {
			return Header{}, fmt.Errorf("xpk: truncated extra header")
		}
		hdrSize = 38 + uint32(binary.BigEndian.Uint16(head[36:38]))
		if int64(hdrSize) > int64(packedSize)+8 {
			return Header{}, fmt.Errorf("xpk: extra header exceeds stream")
		}
	}

	var h Header
	h.Type = typ
	h.PackedSize = packedSize
	h.RawSize = rawSize
	h.HeaderSize = hdrSize
	h.LongHeaders = (flags & 1) != 0
	h.Encrypted = (flags & 2) != 0
	copy(h.Initial16[:], head[16:32])
	return h, nil
}

// ParseHeader validates the XPKF header and XOR checksum at the start of data.
func ParseHeader(data []byte) (Header, error) {
	return parseHeaderBytes(data, int64(len(data)))
}

// ParseHeaderReader validates an XPKF header from r without loading the whole file.
func ParseHeaderReader(r io.ReaderAt, size int64) (Header, error) {
	if size < 44 {
		return Header{}, fmt.Errorf("xpk: file too short")
	}
	var head [38]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return Header{}, err
	}
	return parseHeaderBytes(head[:], size)
}

// Decode decompresses an XPKF stream at the start of data and returns
// (rawBytes, header, totalBytesConsumed, error).
func Decode(data []byte) ([]byte, Header, int, error) {
	return decodeRecursive(data, 0)
}

// DecodeWithSize satisfies packdev.XPKDecoder.
func DecodeWithSize(data []byte) ([]byte, int, error) {
	raw, _, consumed, err := decodeRecursive(data, 0)
	return raw, consumed, err
}

func decodeSubChunk(fourcc string, chunk, dst, prev []byte, state *any, recursion int) error {
	if recursion >= maxRecursionLevel {
		return fmt.Errorf("xpk: recursion limit exceeded")
	}
	regMu.RLock()
	fn, ok := subCodecs[fourcc]
	regMu.RUnlock()
	if !ok {
		return fmt.Errorf("xpk: unsupported sub-codec %q", fourcc)
	}
	return fn(fourcc, chunk, dst, prev, state, recursion)
}

func decodeRecursive(data []byte, recursion int) ([]byte, Header, int, error) {
	if recursion >= maxRecursionLevel {
		return nil, Header{}, 0, fmt.Errorf("xpk: recursion limit exceeded")
	}
	h, err := ParseHeader(data)
	if err != nil {
		return nil, Header{}, 0, err
	}
	if h.Encrypted {
		return nil, h, 0, fmt.Errorf("xpk: password-encrypted XPK (%s) not supported", h.Type)
	}
	if !HasSubCodec(h.Type) {
		return nil, h, 0, fmt.Errorf("xpk: unsupported sub-codec %q", h.Type)
	}

	raw, err := archiveutil.AllocOutput(int64(h.RawSize))
	if err != nil {
		return nil, h, 0, err
	}

	streamEnd := int(h.PackedSize) + 8
	chunkHdrLen := 8
	if h.LongHeaders {
		chunkHdrLen = 12
	}

	curOff := int(h.HeaderSize)
	destOff := 0
	var state any

	for curOff < streamEnd {
		if curOff+chunkHdrLen > streamEnd {
			return nil, h, 0, fmt.Errorf("xpk: truncated chunk header at %d", curOff)
		}
		chHdr := data[curOff : curOff+chunkHdrLen]
		if !xorCheck(chHdr) {
			return nil, h, 0, fmt.Errorf("xpk: chunk header checksum mismatch at %d", curOff)
		}
		chunkType := chHdr[0]
		chkVal := binary.BigEndian.Uint16(chHdr[2:4])
		var packedChunk, rawChunk int
		if h.LongHeaders {
			packedChunk = int(binary.BigEndian.Uint32(chHdr[4:8]))
			rawChunk = int(binary.BigEndian.Uint32(chHdr[8:12]))
		} else {
			packedChunk = int(binary.BigEndian.Uint16(chHdr[4:6]))
			rawChunk = int(binary.BigEndian.Uint16(chHdr[6:8]))
		}

		chunkStart := curOff + chunkHdrLen
		if packedChunk < 0 || chunkStart+packedChunk > streamEnd {
			return nil, h, 0, fmt.Errorf("xpk: chunk payload out of bounds at %d", curOff)
		}
		chunk := data[chunkStart : chunkStart+packedChunk]
		if len(chunk) > 0 && !chunkXORCheck(chunk, chkVal) {
			return nil, h, 0, fmt.Errorf("xpk: chunk data checksum mismatch at %d", curOff)
		}

		if chunkType == 15 {
			break
		}
		if destOff+rawChunk > len(raw) {
			return nil, h, 0, fmt.Errorf("xpk: output overflow (%d + %d > %d)", destOff, rawChunk, len(raw))
		}
		if rawChunk > 0 {
			prev := raw[:destOff]
			dst := raw[destOff : destOff+rawChunk]
			switch chunkType {
			case 0: // raw uncompressed chunk
				if len(chunk) != rawChunk {
					return nil, h, 0, fmt.Errorf("xpk: raw chunk size mismatch (%d != %d)", len(chunk), rawChunk)
				}
				copy(dst, chunk)
			case 1: // compressed chunk
				if err := decodeSubChunk(h.Type, chunk, dst, prev, &state, recursion); err != nil {
					return nil, h, 0, err
				}
			default:
				return nil, h, 0, fmt.Errorf("xpk: unknown chunk type %d", chunkType)
			}
			destOff += rawChunk
		}

		aligned := (packedChunk + 3) &^ 3
		curOff = chunkStart + aligned
	}

	if destOff != int(h.RawSize) {
		return nil, h, 0, fmt.Errorf("xpk: incomplete output (got %d, want %d)", destOff, h.RawSize)
	}
	checkLen := int(h.RawSize)
	if checkLen > 16 {
		checkLen = 16
	}
	if !bytes.Equal(h.Initial16[:checkLen], raw[:checkLen]) {
		return nil, h, 0, fmt.Errorf("xpk: initial-16-byte verification failed")
	}
	return raw, h, streamEnd, nil
}
