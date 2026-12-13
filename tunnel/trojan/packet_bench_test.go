package trojan

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/tunnel"
)

// drainConn 消费对端写入，模拟网络
type drainConn struct {
	net.Conn
}

func (c *drainConn) Metadata() *tunnel.Metadata { return nil }

// writeWithMetadataOld 原实现的逐包分配版本（基准对照基线）
func (c *PacketConn) writeWithMetadataOld(payload []byte, metadata *tunnel.Metadata) (int, error) {
	packet := make([]byte, 0, MaxPacketSize)
	w := bytes.NewBuffer(packet)
	metadata.Address.WriteTo(w)

	length := len(payload)
	lengthBuf := [2]byte{}
	crlf := [2]byte{0x0d, 0x0a}

	binary.BigEndian.PutUint16(lengthBuf[:], uint16(length))
	w.Write(lengthBuf[:])
	w.Write(crlf[:])
	w.Write(payload)

	_, err := c.Conn.Write(w.Bytes())
	return len(payload), err
}

func benchPacketConn(b *testing.B) (*PacketConn, *tunnel.Metadata, []byte) {
	b.Helper()
	client, server := net.Pipe()
	go func() {
		buf := make([]byte, 64*1024)
		for {
			if _, err := server.Read(buf); err != nil {
				return
			}
		}
	}()
	b.Cleanup(func() {
		client.Close()
		server.Close()
	})
	metadata := &tunnel.Metadata{
		Address: tunnel.NewAddressFromHostPort("udp", "example.com", 443),
	}
	payload := make([]byte, 1024)
	return &PacketConn{Conn: &drainConn{Conn: client}}, metadata, payload
}

func BenchmarkPacketWriteWithMetadata(b *testing.B) {
	c, metadata, payload := benchPacketConn(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.WriteWithMetadata(payload, metadata); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPacketWriteWithMetadataOld(b *testing.B) {
	c, metadata, payload := benchPacketConn(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.writeWithMetadataOld(payload, metadata); err != nil {
			b.Fatal(err)
		}
	}
}

// 池化缓冲跨包复用不会串包：连续两包内容各自完整
func TestPacketWriteWithMetadataContentStable(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	received := make([][]byte, 0, 2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		for len(received) < 2 {
			n, err := server.Read(buf)
			if err != nil {
				return
			}
			received = append(received, append([]byte(nil), buf[:n]...))
		}
	}()

	c := &PacketConn{Conn: &drainConn{Conn: client}}
	metadata := &tunnel.Metadata{
		Address: tunnel.NewAddressFromHostPort("udp", "example.com", 443),
	}
	payloadA := bytes.Repeat([]byte("A"), 1000)
	payloadB := bytes.Repeat([]byte("B"), 1000)
	if _, err := c.WriteWithMetadata(payloadA, metadata); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WriteWithMetadata(payloadB, metadata); err != nil {
		t.Fatal(err)
	}
	wg.Wait()

	for i, want := range [][]byte{payloadA, payloadB} {
		got := received[i]
		if !bytes.HasSuffix(got, want) {
			t.Fatalf("packet %d payload corrupted", i)
		}
		// 头部为 ATYP(1)+domainLen(1)+domain(11)+port(2)+length(2)+crlf(2) = 19
		if len(got) != 19+len(want) {
			t.Fatalf("packet %d unexpected size %d", i, len(got))
		}
	}
	// debug 关闭时逐包日志判级路径不触发格式化
	if log.IsDebugEnabled() {
		t.Log("debug enabled in test env")
	}
	_ = io.Discard
}
