package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// HalfConn is a net.Conn supporting write-side shutdown (TCP, smux v2 stream).
type HalfConn interface {
	net.Conn
	CloseWrite() error
}

// CopyBufSize is one default smux frame; larger reads would only be split
// again by the stream writer.
const CopyBufSize = 16 * 1024

var copyBufs = sync.Pool{New: func() any { b := make([]byte, CopyBufSize); return &b }}

// GetCopyBuf returns a pooled CopyBufSize buffer for a relay/pump loop. Give
// it back with PutCopyBuf once nothing references its contents any more.
func GetCopyBuf() *[]byte { return copyBufs.Get().(*[]byte) }

// PutCopyBuf returns a buffer obtained from GetCopyBuf to the pool.
func PutCopyBuf(b *[]byte) { copyBufs.Put(b) }

// copyHalf copies src to dst until EOF. A source that can push its own
// buffers (smux stream) needs no copy buffer at all; any other source uses one
// pooled buffer. TCPConn's WriteTo is bypassed on purpose: with a non-socket
// destination it falls back to io.Copy, which allocates a fresh 32 KiB buffer
// per call.
func copyHalf(dst, src HalfConn) error {
	if _, tcp := src.(*net.TCPConn); !tcp {
		if wt, ok := src.(io.WriterTo); ok {
			_, err := wt.WriteTo(dst)
			return err
		}
	}
	bp := GetCopyBuf()
	defer PutCopyBuf(bp)
	_, err := io.CopyBuffer(dst, struct{ io.Reader }{src}, *bp)
	return err
}

// Relay propagates normal EOF via CloseWrite, then permits a bounded reverse
// drain. Errors/cancellation abort both directions. Close itself may be subject
// to implementation-specific internal timeouts; test under backpressure.
func Relay(ctx context.Context, a, b HalfConn, drain time.Duration) error {
	if drain <= 0 {
		return errors.New("positive drain timeout required")
	}
	var once sync.Once
	abort := func() {
		once.Do(func() {
			_ = a.SetDeadline(time.Now())
			_ = b.SetDeadline(time.Now())
			_ = b.Close()
			_ = a.Close()
		})
	}
	defer abort()
	results := make(chan error, 2)
	copyOne := func(dst, src HalfConn) {
		err := copyHalf(dst, src)
		if err == nil {
			err = dst.CloseWrite()
		}
		results <- err
	}
	go copyOne(a, b)
	go copyOne(b, a)
	var first error
	select {
	case first = <-results:
	case <-ctx.Done():
		abort()
		<-results
		<-results
		return ctx.Err()
	}
	if first != nil {
		abort()
		return errors.Join(first, <-results)
	}
	timer := time.NewTimer(drain)
	defer timer.Stop()
	select {
	case second := <-results:
		return second
	case <-ctx.Done():
		abort()
		<-results
		return ctx.Err()
	case <-timer.C:
		abort()
		<-results
		return errors.New("reverse drain timeout")
	}
}
