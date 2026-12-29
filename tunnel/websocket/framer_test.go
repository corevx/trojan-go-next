package websocket

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

// 本实现客户端 ↔ x/net/websocket 旧服务端：向后兼容旧版 trojan-go 部署
func TestInteropWithLegacyServer(t *testing.T) {
	wsServer := websocket.Server{
		Handler: func(conn *websocket.Conn) {
			conn.PayloadType = websocket.BinaryFrame
			buf := make([]byte, 4096)
			for {
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				if _, err := conn.Write(buf[:n]); err != nil {
					return
				}
			}
		},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go http.Serve(ln, wsServer)

	tcpConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	wsConn, err := clientHandshake(tcpConn, "localhost", "/")
	if err != nil {
		t.Fatalf("handshake with legacy server failed: %v", err)
	}

	payload := make([]byte, 2048)
	rand.Read(payload)
	got := make([]byte, len(payload))
	readDone := make(chan error, 1)
	go func() {
		total := 0
		for total < len(payload) {
			n, err := wsConn.Read(got[total:])
			if err != nil {
				readDone <- err
				return
			}
			total += n
		}
		readDone <- nil
	}()
	if _, err := wsConn.Write(payload); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("roundtrip payload mismatch against legacy server")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("legacy server did not echo within window")
	}
}

// 帧编解码单元：手动构造掩码帧（ping → 自动 pong），数据帧原样交付
func TestFrameCodecServerSide(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	c, err := newWSFrameConn(server, false)
	if err != nil {
		t.Fatal(err)
	}

	writeMaskedFrame := func(opcode byte, fin bool, payload []byte) {
		key := [4]byte{0x12, 0x34, 0x56, 0x78}
		var header [6]byte
		first := byte(0x00)
		if fin {
			first = 0x80
		}
		header[0] = first | opcode
		header[1] = 0x80 | byte(len(payload))
		copy(header[2:], key[:])
		masked := make([]byte, len(payload))
		copy(masked, payload)
		for i := range masked {
			masked[i] ^= key[i&3]
		}
		client.Write(append(header[:], masked...))
	}

	// 时序：先起 Read 协程 → 发 ping（pipe 同步写，Read 必须已就位）→
	// 读 pong（解除 Read 回 pong 的同步写阻塞）→ 发数据帧 → 验证交付
	errChan := make(chan error, 1)
	buf := make([]byte, 64)
	go func() {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			errChan <- err
			return
		}
		if string(buf[:n]) != "hello-frame" {
			t.Errorf("payload mismatch: %q", buf[:n])
		}
		errChan <- nil
	}()

	writeMaskedFrame(opPing, true, []byte("pingdata"))

	// 读 pong 帧（无掩码）：解除 Read 的 pong 写阻塞
	var pongHeader [2]byte
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(client, pongHeader[:]); err != nil {
		t.Fatal(err)
	}
	if pongHeader[0] != 0x80|opPong {
		t.Fatalf("expected pong frame, got opcode %x", pongHeader[0])
	}
	pongLen := int(pongHeader[1] & 0x7F)
	pongPayload := make([]byte, pongLen)
	if _, err := io.ReadFull(client, pongPayload); err != nil {
		t.Fatal(err)
	}
	if string(pongPayload) != "pingdata" {
		t.Fatalf("pong payload mismatch: %q", pongPayload)
	}

	writeMaskedFrame(opBinary, true, []byte("hello-frame"))
	select {
	case err := <-errChan:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("read timed out")
	}
}

// 分片消息聚合：binary(FIN=0) + continuation(FIN=1) 组成一条消息
func TestFrameCodecFragmentation(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	c, err := newWSFrameConn(server, false)
	if err != nil {
		t.Fatal(err)
	}

	part1 := bytes.Repeat([]byte("A"), 100)
	part2 := bytes.Repeat([]byte("B"), 50)
	key := [4]byte{0x01, 0x02, 0x03, 0x04}
	go func() {
		mask := func(p []byte) []byte {
			m := make([]byte, len(p))
			copy(m, p)
			for i := range m {
				m[i] ^= key[i&3]
			}
			return m
		}
		client.Write([]byte{0x02, 0x80 | byte(len(part1)), key[0], key[1], key[2], key[3]})
		client.Write(mask(part1))
		client.Write([]byte{0x80, 0x80 | byte(len(part2)), key[0], key[1], key[2], key[3]})
		client.Write(mask(part2))
	}()

	want := append(append([]byte{}, part1...), part2...)
	got := make([]byte, len(want))
	total := 0
	for total < len(want) {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := c.Read(got[total:])
		if err != nil {
			t.Fatal(err)
		}
		total += n
	}
	if !bytes.Equal(got, want) {
		t.Fatal("fragmented message mismatch")
	}
}

// 超大声明长度拒绝：帧头声明 > maxMessageSize 时报错且不按值分配
func TestFrameCodecRejectsHugeLength(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	c, err := newWSFrameConn(server, false)
	if err != nil {
		t.Fatal(err)
	}
	var header [10]byte
	header[0] = 0x82 // FIN + binary
	header[1] = 127
	binary.BigEndian.PutUint64(header[2:], uint64(0x7FFFFFFF))
	go client.Write(header[:])

	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	if _, err := c.Read(buf); err == nil {
		t.Fatal("oversized frame must be rejected")
	}
}

type shortWriteConn struct {
	net.Conn
	limit int
	wrote int
	err   error
}

func (c *shortWriteConn) Write(p []byte) (int, error) {
	rem := c.limit - c.wrote
	if rem <= 0 {
		return 0, c.err
	}
	if len(p) > rem {
		c.wrote += rem
		return rem, c.err
	}
	c.wrote += len(p)
	return len(p), nil
}

// TestServerWriteBuffersFramesAndDecodes verifies that server-side WriteBuffers
// emits a single properly framed unmasked binary RFC6455 frame, returns only the
// payload byte count, handles empty inputs, and accounts partial writes properly.
func TestServerWriteBuffersFramesAndDecodes(t *testing.T) {
	cases := []struct {
		name string
		vecs [][]byte
	}{
		{"short", [][]byte{[]byte("hdr-1234"), []byte("payload-data")}},
		{"ext16", [][]byte{bytes.Repeat([]byte("A"), 200), bytes.Repeat([]byte("B"), 300)}},
		{"ext64", [][]byte{bytes.Repeat([]byte("X"), 40000), bytes.Repeat([]byte("Y"), 30000)}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientRaw, serverRaw := net.Pipe()
			defer clientRaw.Close()
			defer serverRaw.Close()

			serverConn, err := newWSFrameConn(serverRaw, false)
			if err != nil {
				t.Fatal(err)
			}
			clientConn, err := newWSFrameConn(clientRaw, true)
			if err != nil {
				t.Fatal(err)
			}

			var want []byte
			for _, seg := range tc.vecs {
				want = append(want, seg...)
			}

			// Snapshot original vector slice headers to verify no mutation.
			origLen := len(tc.vecs)
			origFirst := tc.vecs[0]

			writeErr := make(chan error, 1)
			writeN := make(chan int, 1)
			go func() {
				_ = serverConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
				n, err := serverConn.WriteBuffers(tc.vecs)
				writeN <- n
				writeErr <- err
			}()

			got := make([]byte, len(want))
			_ = clientConn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(clientConn, got); err != nil {
				t.Fatalf("client failed to decode server WriteBuffers frame: %v", err)
			}
			if err := <-writeErr; err != nil {
				t.Fatalf("server WriteBuffers failed: %v", err)
			}
			if n := <-writeN; n != len(want) {
				t.Fatalf("WriteBuffers returned %d bytes, want payload length %d", n, len(want))
			}
			if !bytes.Equal(got, want) {
				t.Fatal("decoded payload mismatch")
			}
			if len(tc.vecs) != origLen || !bytes.Equal(tc.vecs[0], origFirst) {
				t.Fatal("WriteBuffers mutated caller vector")
			}

			// Verify wire header directly: FIN=1, opcode=opBinary, MASK=0.
			wireClient, wireServer := net.Pipe()
			defer wireClient.Close()
			defer wireServer.Close()
			ws, err := newWSFrameConn(wireServer, false)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				_ = ws.SetWriteDeadline(time.Now().Add(3 * time.Second))
				_, _ = ws.WriteBuffers(tc.vecs)
			}()
			var h [2]byte
			_ = wireClient.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(wireClient, h[:]); err != nil {
				t.Fatal(err)
			}
			if h[0] != 0x80|opBinary {
				t.Fatalf("expected FIN+opBinary (0x82), got 0x%02x", h[0])
			}
			if h[1]&0x80 != 0 {
				t.Fatal("server frame must not be masked")
			}
			var gotLen uint64
			switch h[1] & 0x7F {
			case 126:
				var ext [2]byte
				if _, err := io.ReadFull(wireClient, ext[:]); err != nil {
					t.Fatal(err)
				}
				gotLen = uint64(binary.BigEndian.Uint16(ext[:]))
			case 127:
				var ext [8]byte
				if _, err := io.ReadFull(wireClient, ext[:]); err != nil {
					t.Fatal(err)
				}
				gotLen = binary.BigEndian.Uint64(ext[:])
			default:
				gotLen = uint64(h[1] & 0x7F)
			}
			if gotLen != uint64(len(want)) {
				t.Fatalf("wire frame length = %d, want %d", gotLen, len(want))
			}
			// Drain payload so writer goroutine exits cleanly.
			if _, err := io.CopyN(io.Discard, wireClient, int64(gotLen)); err != nil {
				t.Fatal(err)
			}
		})
	}

	// Empty vectors must return (0, nil) without emitting any frame bytes.
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()
	ws, err := newWSFrameConn(serverRaw, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, empty := range [][][]byte{nil, {}, {{}, {}}} {
		n, err := ws.WriteBuffers(empty)
		if err != nil || n != 0 {
			t.Fatalf("empty WriteBuffers(%v) = (%d, %v), want (0, nil)", empty, n, err)
		}
	}

	// Partial write during header returns 0; partial write mid-payload returns payload bytes written.
	wantErr := errors.New("boom")
	swHdr := &shortWriteConn{limit: 1, err: wantErr}
	wsHdr := &wsFrameConn{Conn: swHdr}
	if n, err := wsHdr.WriteBuffers([][]byte{[]byte("abcdef")}); n != 0 || !errors.Is(err, wantErr) {
		t.Fatalf("partial header write = (%d, %v), want (0, %v)", n, err, wantErr)
	}
	swBody := &shortWriteConn{limit: 5, err: wantErr} // 2B header + 3B payload
	wsBody := &wsFrameConn{Conn: swBody}
	if n, err := wsBody.WriteBuffers([][]byte{[]byte("abcdef")}); n != 3 || !errors.Is(err, wantErr) {
		t.Fatalf("partial body write = (%d, %v), want (3, %v)", n, err, wantErr)
	}
}

// TestFrameCodecRejectsFragmentedControlFrames ensures fragmented ping/pong/close
// frames are rejected per RFC 6455 §5.5.
func TestFrameCodecRejectsFragmentedControlFrames(t *testing.T) {
	ops := []struct {
		name string
		op   byte
	}{
		{"ping", opPing},
		{"pong", opPong},
		{"close", opClose},
	}
	for _, tc := range ops {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			c, err := newWSFrameConn(server, false)
			if err != nil {
				t.Fatal(err)
			}
			key := [4]byte{0x11, 0x22, 0x33, 0x44}
			payload := []byte("frag")
			frame := make([]byte, 0, 6+len(payload))
			frame = append(frame, tc.op, 0x80|byte(len(payload)), key[0], key[1], key[2], key[3])
			for i, b := range payload {
				frame = append(frame, b^key[i&3])
			}
			go func() {
				_, _ = client.Write(frame)
			}()
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 64)
			if _, err := c.Read(buf); err == nil {
				t.Fatalf("fragmented %s control frame must be rejected", tc.name)
			}
		})
	}
}

// TestReadCloseConcurrentNoRace exercises concurrent Read (receiving a close frame
// that sets readClosed) and Close (reading readClosed) under -race.
func TestReadCloseConcurrentNoRace(t *testing.T) {
	for i := 0; i < 100; i++ {
		client, server := net.Pipe()
		c, err := newWSFrameConn(server, false)
		if err != nil {
			client.Close()
			server.Close()
			t.Fatal(err)
		}

		// Close frame (FIN=1, opClose, masked, len=0)
		closeFrame := []byte{0x80 | opClose, 0x80, 0x01, 0x02, 0x03, 0x04}

		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			buf := make([]byte, 64)
			_, _ = c.Read(buf)
		}()
		go func() {
			defer wg.Done()
			_ = c.Close()
		}()
		go func() {
			defer wg.Done()
			_ = client.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = client.Write(closeFrame)
			_ = client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = io.Copy(io.Discard, client)
			_ = client.Close()
		}()
		wg.Wait()
	}
}
