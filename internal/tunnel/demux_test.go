package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/xtaci/smux"
)

func demuxPair(t *testing.T, onServerText, onClientText func(*Demux, []byte) error) (srvDemux, cliDemux *Demux, srvWS, cliWS *websocket.Conn) {
	t.Helper()
	srvReady := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"web-ssh-tunnel.v2"}, CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		defer ws.CloseNow()
		d := NewDemux(context.Background(), ws, 64*1024, 128*1024)
		srvDemux, srvWS = d, ws
		close(srvReady)
		_ = d.Run(func(b []byte) error {
			if onServerText != nil {
				return onServerText(d, b)
			}
			return nil
		}, nil)
	}))
	t.Cleanup(srv.Close)

	cws, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), &websocket.DialOptions{
		Subprotocols: []string{"web-ssh-tunnel.v2"}, CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	<-srvReady
	cliDemux, cliWS = NewDemux(context.Background(), cws, 64*1024, 128*1024), cws
	go func() {
		_ = cliDemux.Run(func(b []byte) error {
			if onClientText != nil {
				return onClientText(cliDemux, b)
			}
			return nil
		}, nil)
	}()
	t.Cleanup(func() {
		cliDemux.Close()
		srvDemux.Close()
		_ = cliWS.CloseNow()
		_ = srvWS.CloseNow()
	})
	return srvDemux, cliDemux, srvWS, cliWS
}

// Verify on-demand activation, stream traffic, idle deactivation without closing
// the WSS, late stale-generation frame drop, and clean re-activation on gen=2.
func TestDemuxOnDemandLifecycleAndStaleGenDrop(t *testing.T) {
	target := newEchoTarget(t, "")
	reg := NewRegistry(8)
	var mu sync.Mutex
	var agentMux *smux.Session

	onAgentText := func(d *Demux, b []byte) error {
		msg := string(b)
		switch {
		case strings.HasPrefix(msg, "open:"):
			gen := uint32(msg[5] - '0')
			gc, err := d.Activate(gen, 256*1024)
			if err != nil {
				return err
			}
			mux, err := NewAgentMuxConn(gc, DefaultMuxConfig())
			if err != nil {
				return err
			}
			mu.Lock()
			agentMux = mux
			mu.Unlock()
			serveAgent(context.Background(), mux, reg, Binding{HostID: "host-123", Epoch: 7}, target.ln.Addr().String())
			return nil
		case strings.HasPrefix(msg, "close:"):
			gen := uint32(msg[6] - '0')
			mu.Lock()
			m := agentMux
			agentMux = nil
			mu.Unlock()
			if m != nil {
				_ = m.Close()
			}
			d.Deactivate(gen)
			return nil
		}
		return nil
	}

	srvD, _, _, cliWS := demuxPair(t, nil, onAgentText)

	// 1) Activate gen=1 with 0-RTT text + binary.
	gc1, err := srvD.ActivateAndSendText(context.Background(), 1, 256*1024, []byte("open:1"))
	if err != nil {
		t.Fatal(err)
	}
	gw1, err := NewGatewayMuxConn(gc1, DefaultMuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	s1, err := OpenSSHStream(context.Background(), gw1, req("s1", "a1"), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	bounce(t, s1, "gen1-ok")
	_ = s1.Close()

	// 2) Deactivate gen=1 (idle hibernation); outer WSS must remain alive.
	_ = srvD.SendText(context.Background(), []byte("close:1"))
	_ = gw1.Close()
	srvD.Deactivate(1)

	// Inject a late in-flight binary frame from retired gen=1: must be dropped,
	// not kill the WebSocket!
	late := make([]byte, 12)
	binary.BigEndian.PutUint32(late[:4], 1)
	copy(late[4:], []byte("stale-b!"))
	if err := cliWS.Write(context.Background(), websocket.MessageBinary, late); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	// 3) Re-activate on gen=2 over the SAME WebSocket!
	gc2, err := srvD.ActivateAndSendText(context.Background(), 2, 256*1024, []byte("open:2"))
	if err != nil {
		t.Fatal(err)
	}
	gw2, err := NewGatewayMuxConn(gc2, DefaultMuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer gw2.Close()
	s2, err := OpenSSHStream(context.Background(), gw2, req("s2", "a1"), 3*time.Second)
	if err != nil {
		t.Fatalf("gen2 stream failed after gen1 hibernation + stale frame: %v", err)
	}
	bounce(t, s2, "gen2-ok")
	_ = s2.Close()
}

// Negative tests: zero generation, future generation before mux.open, and
// short binary frames must all terminate the Demux loop.
func TestDemuxRejectsInvalidBinaryFrames(t *testing.T) {
	cases := []struct {
		name  string
		frame []byte
	}{
		{"too-short", []byte{0x01, 0x02}},
		{"zero-gen", []byte{0x00, 0x00, 0x00, 0x00, 'x'}},
		{"future-gen", []byte{0x00, 0x00, 0x00, 0x09, 'x'}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runErr := make(chan error, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ws, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer ws.CloseNow()
				d := NewDemux(context.Background(), ws, 64*1024, 128*1024)
				runErr <- d.Run(func([]byte) error { return nil }, nil)
			}))
			defer srv.Close()
			cws, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer cws.CloseNow()
			_ = cws.Write(context.Background(), websocket.MessageBinary, tc.frame)
			select {
			case err := <-runErr:
				if !errors.Is(err, ErrInvalidBinaryFrame) {
					t.Fatalf("got %v, want ErrInvalidBinaryFrame", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("demux did not reject invalid binary frame")
			}
		})
	}
}

func TestDemuxWriteBuffersReturnCountExcludesHeader(t *testing.T) {
	got := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		_, data, err := ws.Read(context.Background())
		if err == nil {
			got <- data
		}
	}))
	defer srv.Close()
	cws, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cws.CloseNow()
	d := NewDemux(context.Background(), cws, 64*1024, 128*1024)
	defer d.Close()
	gc, err := d.Activate(42, 64*1024)
	if err != nil {
		t.Fatal(err)
	}
	n, err := gc.WriteBuffers([][]byte{[]byte("hdr8byte"), []byte("payload!")})
	if err != nil {
		t.Fatal(err)
	}
	if n != 16 {
		t.Fatalf("WriteBuffers returned %d, want 16 (excluding 4B mux_gen)", n)
	}
	frame := <-got
	if len(frame) != 20 || binary.BigEndian.Uint32(frame[:4]) != 42 || string(frame[4:]) != "hdr8bytepayload!" {
		t.Fatalf("unexpected wire frame: %x", frame)
	}
	// Closing GenConn must only return io.ErrClosedPipe on future writes, not close ws.
	_ = gc.Close()
	if _, err := gc.Write([]byte("after")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write after close: %v", err)
	}
}

// chunkReader yields its data in fixed-size pieces to exercise ring wrap-around.
type chunkReader struct {
	data []byte
	step int
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.step, len(r.data))
	copy(p, r.data[:n])
	r.data = r.data[n:]
	return n, nil
}

// The ring must deliver bytes in order across wrap-around and growth, and must
// never hold more than maxBuf unread bytes (backpressure onto the read loop).
func TestGenPipeRingOrderGrowthAndBound(t *testing.T) {
	const maxBuf = 4 * pipeInitialBuf
	p := newGenPipe(maxBuf)
	src := make([]byte, 3*1024*1024)
	for i := range src {
		src[i] = byte(i * 7)
	}
	fillErr := make(chan error, 1)
	go func() {
		var err error
		for off := 0; off < len(src) && err == nil; off += 100_000 {
			err = p.fill(context.Background(), &chunkReader{data: src[off:min(off+100_000, len(src))], step: 3001})
		}
		fillErr <- err
	}()
	var got []byte
	buf := make([]byte, 5003)
	for {
		p.mu.Lock()
		if p.n > maxBuf || len(p.buf) > maxBuf {
			p.mu.Unlock()
			t.Fatalf("pipe exceeded bound: n=%d cap=%d", p.n, len(p.buf))
		}
		p.mu.Unlock()
		n, err := p.read(buf)
		got = append(got, buf[:n]...)
		if err != nil || len(got) >= len(src) {
			break
		}
	}
	if err := <-fillErr; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, src) {
		t.Fatalf("ring corrupted data: got %d bytes, want %d", len(got), len(src))
	}
}

// A full pipe blocks fill until ctx ends; a closed pipe drains the rest of the
// message instead of blocking the shared read loop, and reports EOF to readers.
func TestGenPipeFullBlocksAndCloseDiscards(t *testing.T) {
	p := newGenPipe(pipeInitialBuf)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := p.fill(ctx, &chunkReader{data: make([]byte, 2*pipeInitialBuf), step: 4096})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("fill on full pipe: err=%v, want deadline exceeded", err)
	}
	p.mu.Lock()
	if p.n != pipeInitialBuf {
		t.Fatalf("unread=%d, want exactly maxBuf=%d", p.n, pipeInitialBuf)
	}
	p.mu.Unlock()

	p.close()
	rest := &chunkReader{data: make([]byte, 100_000), step: 4096}
	if err := p.fill(context.Background(), rest); err != nil || len(rest.data) != 0 {
		t.Fatalf("closed pipe must discard the message: err=%v left=%d", err, len(rest.data))
	}
	if n, err := p.read(make([]byte, 16)); n != 0 || err != io.EOF {
		t.Fatalf("read after close: n=%d err=%v", n, err)
	}
}

// Closing a generation while the read loop is mid-read must not hand the ring
// to another generation until that read has finished.
func TestGenPipeCloseWhileFillingDoesNotShareRing(t *testing.T) {
	for i := 0; i < 200; i++ {
		p := newGenPipe(pipeInitialBuf)
		started := make(chan struct{})
		release := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- p.fill(context.Background(), readerFunc(func(b []byte) (int, error) {
				close(started)
				<-release
				for j := range b {
					b[j] = 0xAA
				}
				return len(b), io.EOF
			}))
		}()
		<-started
		p.close()
		// A new generation started now must get a ring the old read cannot touch.
		q := newGenPipe(pipeInitialBuf)
		if err := q.fill(context.Background(), &chunkReader{data: bytes.Repeat([]byte{0x55}, 1000), step: 1000}); err != nil {
			t.Fatal(err)
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		out := make([]byte, 1000)
		n, _ := q.read(out)
		if n != 1000 || !bytes.Equal(out, bytes.Repeat([]byte{0x55}, 1000)) {
			t.Fatalf("iteration %d: ring shared with a retired generation", i)
		}
		q.close()
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
