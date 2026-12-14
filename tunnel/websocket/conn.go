package websocket

import (
	"github.com/p4gefau1t/trojan-go/tunnel"
)

// OutboundConn 包装 wsFrameConn：wsFrameConn 内嵌底层 TCP 连接，
// RemoteAddr 自然来自 TCP（原实现的 ws:// 前缀问题不存在）
type OutboundConn struct {
	*wsFrameConn
}

func (c *OutboundConn) Metadata() *tunnel.Metadata {
	return nil
}

// InboundConn 服务端入站连接；Close 与 OutboundConn 一致
// （close 帧尽力发送 + 底层连接关闭）
type InboundConn struct {
	OutboundConn
}
