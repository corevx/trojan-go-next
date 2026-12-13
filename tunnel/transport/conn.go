package transport

import (
	"net"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/tunnel"
)

type Conn struct {
	net.Conn
}

func (c *Conn) Metadata() *tunnel.Metadata {
	return nil
}

// WriteBuffers 支持向量写：目标是 TCP 连接时经 net.Buffers 走 writev，
// 上层（trojan/smux）的 scatter-gather 向量得以直抵内核，消除整帧拼接拷贝
func (c *Conn) WriteBuffers(v [][]byte) (int, error) {
	return common.WriteBuffers(c.Conn, v)
}
