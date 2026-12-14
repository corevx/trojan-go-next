package websocket

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/http"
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
