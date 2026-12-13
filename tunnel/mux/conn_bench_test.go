package mux

import (
	"io"
	"net"
	"testing"

	"github.com/p4gefau1t/trojan-go/tunnel"
)

// discardTunnelConn 将 net.Conn 适配为 tunnel.Conn，写入被对端丢弃
type discardTunnelConn struct {
	net.Conn
}

func (c *discardTunnelConn) Metadata() *tunnel.Metadata { return nil }

type vectorWriteConn struct {
	net.Conn
}

func (c *vectorWriteConn) Metadata() *tunnel.Metadata { return nil }

func (c *vectorWriteConn) WriteBuffers(v [][]byte) (int, error) {
	total := 0
	for _, b := range v {
		total += len(b)
	}
	for _, b := range v {
		if _, err := c.Conn.Write(b); err != nil {
			return total, err
		}
	}
	return total, nil
}

func newBenchStickyConn(b *testing.B, withWriteBuffers bool) *stickyConn {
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
	var base tunnel.Conn = &discardTunnelConn{Conn: client}
	if withWriteBuffers {
		base = &vectorWriteConn{Conn: client}
	}
	return NewStickyConn(base)
}

// drainer 确保 pipe 写入不阻塞的兜底（与上方 goroutine 重复无害）
var _ io.ReadWriteCloser = (net.Conn)(nil)

func benchmarkStickyWrite(b *testing.B, size int) {
	for _, wbuf := range []bool{false, true} {
		name := "plain"
		if wbuf {
			name = "writebuffers"
		}
		b.Run(name+"/noqueue", func(b *testing.B) {
			c := newBenchStickyConn(b, wbuf)
			payload := make([]byte, size)
			payload[0] = 1
			payload[1] = 3 // 数据帧
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := c.Write(payload); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(name+"/synqueue", func(b *testing.B) {
			c := newBenchStickyConn(b, wbuf)
			payload := make([]byte, size)
			payload[0] = 1
			payload[1] = 3 // 数据帧
			syn := make([]byte, 8)
			syn[0] = 1
			syn[1] = 0 // cmdSYN
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				c.synQueue <- syn
				if _, err := c.Write(payload); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkStickyWrite4K(b *testing.B)  { benchmarkStickyWrite(b, 4*1024) }
func BenchmarkStickyWrite64K(b *testing.B) { benchmarkStickyWrite(b, 64*1024) }
