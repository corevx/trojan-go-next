package websocket

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"io"
	"net"
	"testing"

	"golang.org/x/net/websocket"
)

// discardConn 丢弃全部写入，隔离编解码成本（无内核回环/回显服务噪声）
type discardConn struct {
	net.Conn
}

func (c *discardConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *discardConn) Read(p []byte) (int, error)  { return 0, io.EOF }
func (c *discardConn) Close() error                { return nil }
func (c *discardConn) RemoteAddr() net.Addr        { return nil }
func (c *discardConn) LocalAddr() net.Addr         { return nil }

// BenchmarkWSCodecWrite64K 本实现：64KB 帧 masked 写（头部组装+掩码+写出）
func BenchmarkWSCodecWrite64K(b *testing.B) {
	conn, err := newWSFrameConn(&discardConn{}, true)
	if err != nil {
		b.Fatal(err)
	}
	frame := make([]byte, 64*1024)
	b.SetBytes(int64(len(frame)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := conn.Write(frame); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkWSCodecWrite64KLegacy x/net/websocket 同场景基线
func BenchmarkWSCodecWrite64KLegacy(b *testing.B) {
	cfg, err := websocket.NewConfig("ws://localhost/", "http://localhost/")
	if err != nil {
		b.Fatal(err)
	}
	client, peer := net.Pipe()
	// 对端自动完成握手应答（读取 Sec-WebSocket-Key 并回 101），随后读走
	// 全部帧字节（模拟无背压网络）
	go func() {
		buf := make([]byte, 4096)
		n := 0
		key := ""
		for n < len(buf) {
			m, err := peer.Read(buf[n:])
			if err != nil {
				return
			}
			n += m
			if i := bytes.Index(buf[:n], []byte("Sec-WebSocket-Key: ")); i >= 0 {
				rest := buf[i+len("Sec-WebSocket-Key: ") : n]
				if j := bytes.IndexByte(rest, '\r'); j >= 0 {
					key = string(rest[:j])
					break
				}
			}
		}
		h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(h[:])
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
		peer.Write([]byte(resp))
		sink := make([]byte, 128*1024)
		for {
			if _, err := peer.Read(sink); err != nil {
				return
			}
		}
	}()
	defer client.Close()
	wsConn, err := websocket.NewClient(cfg, client)
	if err != nil {
		b.Fatal(err)
	}
	wsConn.PayloadType = websocket.BinaryFrame
	frame := make([]byte, 64*1024)
	b.SetBytes(int64(len(frame)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := wsConn.Write(frame); err != nil {
			b.Fatal(err)
		}
	}
}
