package identify

import (
	"bytes"
	"io"
)

const (
	cacheHeadBytes = 64 * 1024 // covers 16–64 KiB header/text scans + ISO9660/UDF @ 32 KiB + small files in 1 ReadAt
	cacheTailBytes = 66 * 1024 // covers ZIP EOCD (66 KiB) and EOF trailers (ZAR, DWC, RKV, Siva, DMG, VHD)
)

// cachedReaderAt caches the leading and trailing regions of an io.ReaderAt so
// probing 220+ registered formats during Identify avoids hundreds of redundant
// OS pread/ReadFile syscalls on the same file header and trailer bytes.
type cachedReaderAt struct {
	r         io.ReaderAt
	size      int64
	head      []byte
	tail      []byte
	tailOff   int64
	tailValid bool
}

func newCachedReaderAt(r io.ReaderAt, size int64) io.ReaderAt {
	if size <= 0 {
		return r
	}
	// Already in-memory or already wrapped: avoid double-copying.
	switch r.(type) {
	case *bytes.Reader, *cachedReaderAt:
		return r
	}
	headLen := int64(cacheHeadBytes)
	if size < headLen {
		headLen = size
	}
	head := make([]byte, int(headLen))
	n, err := r.ReadAt(head, 0)
	if n == 0 && err != nil {
		return r
	}
	return &cachedReaderAt{
		r:    r,
		size: size,
		head: head[:n],
	}
}

func (c *cachedReaderAt) ensureTail() {
	if c.tailValid || int64(len(c.head)) >= c.size {
		return
	}
	c.tailValid = true
	start := c.size - cacheTailBytes
	if start < int64(len(c.head)) {
		start = int64(len(c.head))
	}
	length := c.size - start
	if length <= 0 {
		return
	}
	buf := make([]byte, int(length))
	n, _ := c.r.ReadAt(buf, start)
	if n > 0 {
		c.tail = buf[:n]
		c.tailOff = start
	}
}

func (c *cachedReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, io.ErrUnexpectedEOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= c.size {
		return 0, io.EOF
	}
	end := off + int64(len(p))

	// Fast path 1: fully satisfied by cached head (handles >95% of format Probes).
	if end <= int64(len(c.head)) {
		copy(p, c.head[off:end])
		return len(p), nil
	}
	// Fast path 1b: entire file is in head, read extends past EOF.
	if int64(len(c.head)) >= c.size && off < int64(len(c.head)) {
		n := copy(p, c.head[off:])
		return n, io.EOF
	}

	// Fast path 2: read inside the tail window.
	tailStart := c.size - cacheTailBytes
	if tailStart < int64(len(c.head)) {
		tailStart = int64(len(c.head))
	}
	if off >= tailStart {
		c.ensureTail()
		if len(c.tail) > 0 && off >= c.tailOff {
			rel := off - c.tailOff
			if rel < int64(len(c.tail)) {
				if rel+int64(len(p)) <= int64(len(c.tail)) {
					copy(p, c.tail[rel:rel+int64(len(p))])
					return len(p), nil
				}
				if c.tailOff+int64(len(c.tail)) >= c.size {
					n := copy(p, c.tail[rel:])
					return n, io.EOF
				}
			}
		}
	}

	// Fallback: direct read from underlying ReaderAt.
	return c.r.ReadAt(p, off)
}
