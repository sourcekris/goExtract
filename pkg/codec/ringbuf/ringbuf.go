package ringbuf

import "io"

// RingBuffer is a power-of-two sliding-window history buffer for LZSS/LZ77 decoders.
type RingBuffer struct {
	Buf  []byte
	Mask int
	Pos  int
	Out  io.Writer
	// Limit bounds total bytes emitted if Limit >= 0.
	Limit   int64
	Written int64
}

// New creates a RingBuffer with a power-of-two window size filled with fillByte.
func New(size int, fillByte byte, out io.Writer, limit int64) *RingBuffer {
	buf := make([]byte, size)
	if fillByte != 0 {
		for i := range buf {
			buf[i] = fillByte
		}
	}
	return &RingBuffer{
		Buf:   buf,
		Mask:  size - 1,
		Out:   out,
		Limit: limit,
	}
}

// Done reports whether the configured output byte limit has been reached.
func (rb *RingBuffer) Done() bool {
	return rb.Limit >= 0 && rb.Written >= rb.Limit
}

// WriteByte appends a literal byte to both the history window and output.
func (rb *RingBuffer) WriteByte(b byte) error {
	if rb.Done() {
		return nil
	}
	rb.Buf[rb.Pos] = b
	rb.Pos = (rb.Pos + 1) & rb.Mask
	if rb.Out != nil {
		if _, err := rb.Out.Write([]byte{b}); err != nil {
			return err
		}
	}
	rb.Written++
	return nil
}

// CopyFromAbs copies length bytes starting at absolute window index startPos.
func (rb *RingBuffer) CopyFromAbs(startPos, length int) error {
	for i := 0; i < length; i++ {
		if rb.Done() {
			return nil
		}
		b := rb.Buf[(startPos+i)&rb.Mask]
		if err := rb.WriteByte(b); err != nil {
			return err
		}
	}
	return nil
}

// CopyFromDist copies length bytes from dist bytes before current Pos (dist >= 1).
func (rb *RingBuffer) CopyFromDist(dist, length int) error {
	start := (rb.Pos - dist) & rb.Mask
	return rb.CopyFromAbs(start, length)
}
