// Package archiveutil provides shared bounds-checked allocation, slice reading,
// filename normalization, delta post-filtering, and header checksum helpers for
// native archive format implementations.
package archiveutil

import (
	"bytes"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
)

const (
	// DefaultMaxMemberBytes caps single-member uncompressed in-memory allocations
	// (256 MiB) to prevent multi-gigabyte OOM DoS from corrupted 32-bit header sizes.
	DefaultMaxMemberBytes int64 = 256 << 20

	// MaxPreallocBytes caps upfront capacity hints for growable output buffers
	// (16 MiB) so small corrupted inputs cannot trigger large allocations before decoding.
	MaxPreallocBytes int64 = 16 << 20

	maxInt = int64(^uint(0) >> 1)
)

// ErrSizeLimitExceeded is returned when an archive member's declared or decoded
// size exceeds the configured safety limit.
var ErrSizeLimitExceeded = errors.New("archiveutil: member size exceeds safety limit")

// CheckOutputSize validates an untrusted uncompressed member size against maxBytes
// (defaulting to DefaultMaxMemberBytes when maxBytes <= 0) and platform int bounds,
// returning a capped initial buffer capacity hint (<= MaxPreallocBytes).
func CheckOutputSize(origSize, maxBytes int64) (int, error) {
	if origSize < 0 {
		return 0, fmt.Errorf("archiveutil: negative uncompressed size %d", origSize)
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxMemberBytes
	}
	if origSize > maxBytes || origSize > maxInt {
		return 0, fmt.Errorf("%w (%d > %d)", ErrSizeLimitExceeded, origSize, maxBytes)
	}
	capHint := origSize
	if capHint > MaxPreallocBytes {
		capHint = MaxPreallocBytes
	}
	return int(capHint), nil
}

// AllocOutput validates origSize against DefaultMaxMemberBytes and allocates
// an exact-length byte slice (returning nil, nil when origSize == 0).
func AllocOutput(origSize int64) ([]byte, error) {
	if _, err := CheckOutputSize(origSize, DefaultMaxMemberBytes); err != nil {
		return nil, err
	}
	if origSize == 0 {
		return nil, nil
	}
	return make([]byte, int(origSize)), nil
}

// ReadSlice bounds-checks [off, off+n) against totalSize (and DefaultMaxMemberBytes)
// and reads n bytes from r.
func ReadSlice(r io.ReaderAt, totalSize, off, n int64) ([]byte, error) {
	if off < 0 || n < 0 || off > totalSize || n > totalSize-off {
		return nil, fmt.Errorf("archiveutil: slice [%d..%d) exceeds archive size %d", off, off+n, totalSize)
	}
	if n > DefaultMaxMemberBytes || n > maxInt {
		return nil, fmt.Errorf("%w: compressed slice %d bytes", ErrSizeLimitExceeded, n)
	}
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, int(n))
	if _, err := r.ReadAt(buf, off); err != nil {
		return nil, err
	}
	return buf, nil
}

// NormalizePath converts DOS backslashes to forward slashes and strips leading slashes.
func NormalizePath(s string) string {
	return strings.TrimLeft(strings.ReplaceAll(s, "\\", "/"), "/")
}

// CleanName truncates raw at the first NUL byte, rejects control characters
// (< 0x20 or 0x7F), normalizes path separators, and rejects empty names.
func CleanName(raw []byte) (string, error) {
	if nul := bytes.IndexByte(raw, 0); nul >= 0 {
		raw = raw[:nul]
	}
	for _, c := range raw {
		if c < 0x20 || c == 0x7F {
			return "", fmt.Errorf("archiveutil: invalid filename byte 0x%02x", c)
		}
	}
	name := strings.TrimSpace(NormalizePath(string(raw)))
	name = strings.TrimLeft(name, "/")
	if name == "" {
		return "", errors.New("archiveutil: empty filename")
	}
	return name, nil
}

// UndoDelta reverses a byte-wise delta-N filter in place (buf[i] += buf[i-step]).
func UndoDelta(buf []byte, step int) {
	if step <= 0 {
		return
	}
	for i := step; i < len(buf); i++ {
		buf[i] += buf[i-step]
	}
}

// CRC32Uninverted returns the uninverted IEEE CRC-32 checksum of data
// (init 0xFFFFFFFF, polynomial 0xEDB88320, no final XOR) — used by ACE,
// Compact Pro, and SQX.
func CRC32Uninverted(data []byte) uint32 {
	return ^crc32.ChecksumIEEE(data)
}

// CRC16HoleIEEE returns the low 16 bits of the IEEE CRC-32 of data with the
// 2-byte checksum field at hole treated as zero.
func CRC16HoleIEEE(data []byte, hole int) uint16 {
	if hole < 0 || len(data) < hole+2 {
		return 0xFFFF
	}
	var zeros [2]byte
	c := crc32.Update(0, crc32.IEEETable, data[:hole])
	c = crc32.Update(c, crc32.IEEETable, zeros[:])
	c = crc32.Update(c, crc32.IEEETable, data[hole+2:])
	return uint16(c & 0xFFFF)
}
