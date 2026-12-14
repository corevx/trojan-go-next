package socks

import (
	"bytes"
	"context"
	"net"
	"sync"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/tunnel"
)

// udpBufPool 复用 UDP 逐包缓冲（MaxPacketSize+300 覆盖头部）。packetInfo
// 持有 pooledBuf 字段记录缓冲归属，消费方用毕归还，避免高 PPS 下的逐包堆分配
var udpBufPool = sync.Pool{
	New: func() interface{} {
		buf := make([]byte, MaxPacketSize+300)
		return &buf // 存指针避免 sync.Pool 的 SA6002 切片接口装箱分配
	},
}

type Conn struct {
	net.Conn
	metadata *tunnel.Metadata
}

func (c *Conn) Metadata() *tunnel.Metadata {
	return c.metadata
}

type packetInfo struct {
	metadata  *tunnel.Metadata
	payload   []byte
	pooledBuf []byte // payload 所属的池化缓冲整体；nil 表示非池化（调用方自带）
}

// putPooled 归还 packetInfo 携带的池化缓冲（幂等：pooledBuf 置空）
func (i *packetInfo) putPooled() {
	if i.pooledBuf != nil {
		pooled := i.pooledBuf[:cap(i.pooledBuf)]
		udpBufPool.Put(&pooled)
		i.pooledBuf = nil
	}
}

type PacketConn struct {
	net.PacketConn
	input  chan *packetInfo
	output chan *packetInfo
	src    net.Addr
	ctx    context.Context
	cancel context.CancelFunc
}

func (c *PacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	panic("implement me")
}

func (c *PacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	panic("implement me")
}

func (c *PacketConn) Close() error {
	c.cancel()
	return nil
}

// WriteWithMetadata 输出方向异步（经 channel 交由 dispatch goroutine 回写
// 客户端），调用方可能在写完成前复用/归还 p，因此这里立即拷入池化缓冲
func (c *PacketConn) WriteWithMetadata(p []byte, m *tunnel.Metadata) (int, error) {
	buf := *(udpBufPool.Get().(*[]byte))
	// 地址序列化先落在栈上临时缓冲，避免 appendAssign 的跨变量追加告警
	var addrScratch [300]byte
	ab := bytes.NewBuffer(addrScratch[:0])
	m.Address.WriteTo(ab)

	payload := buf[:0]
	payload = append(payload, 0, 0, 0) // RSV, FRAG
	payload = append(payload, ab.Bytes()...)
	payload = append(payload, p...)

	select {
	case c.output <- &packetInfo{
		metadata:  m,
		payload:   payload,
		pooledBuf: buf,
	}:
		return len(p), nil
	case <-c.ctx.Done():
		udpBufPool.Put(&buf)
		return 0, common.NewError("socks packet conn closed")
	}
}

func (c *PacketConn) ReadWithMetadata(p []byte) (int, *tunnel.Metadata, error) {
	select {
	case info := <-c.input:
		n := copy(p, info.payload)
		info.putPooled()
		return n, info.metadata, nil
	case <-c.ctx.Done():
		return 0, nil, common.NewError("socks packet conn closed")
	}
}
