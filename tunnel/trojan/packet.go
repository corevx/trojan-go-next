package trojan

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/tunnel"
)

type PacketConn struct {
	tunnel.Conn
}

// udpPacketPool 复用 UDP 逐包的组装缓冲（头部 ≤ 270B + 最大载荷 8KB）：
// 高 PPS 场景消除每包一次堆分配。本包内的调用是同步写，用毕即还，无跨
// goroutine 生命周期问题
var udpPacketPool = sync.Pool{
	New: func() interface{} {
		buf := make([]byte, MaxPacketSize+300)
		return &buf // 存指针避免 sync.Pool 的 SA6002 切片接口装箱分配
	},
}

func (c *PacketConn) ReadFrom(payload []byte) (int, net.Addr, error) {
	return c.ReadWithMetadata(payload)
}

func (c *PacketConn) WriteTo(payload []byte, addr net.Addr) (int, error) {
	address, err := tunnel.NewAddressFromAddr("udp", addr.String())
	if err != nil {
		return 0, err
	}
	m := &tunnel.Metadata{
		Address: address,
	}
	return c.WriteWithMetadata(payload, m)
}

func (c *PacketConn) WriteWithMetadata(payload []byte, metadata *tunnel.Metadata) (int, error) {
	buf := (*(udpPacketPool.Get().(*[]byte)))[:0]
	headerBuf := bytes.NewBuffer(buf)
	metadata.Address.WriteTo(headerBuf)

	length := len(payload)
	lengthBuf := [2]byte{}
	crlf := [2]byte{0x0d, 0x0a}

	binary.BigEndian.PutUint16(lengthBuf[:], uint16(length))
	headerBuf.Write(lengthBuf[:])
	headerBuf.Write(crlf[:])

	packet := append(headerBuf.Bytes(), payload...)
	_, err := c.Conn.Write(packet)
	pooled := headerBuf.Bytes()[:0]
	udpPacketPool.Put(&pooled)

	if log.IsDebugEnabled() {
		log.Debug("udp packet remote", c.RemoteAddr(), "metadata", metadata, "size", length)
	}
	return len(payload), err
}

func (c *PacketConn) ReadWithMetadata(payload []byte) (int, *tunnel.Metadata, error) {
	addr := &tunnel.Address{
		NetworkType: "udp",
	}
	if err := addr.ReadFrom(c.Conn); err != nil {
		return 0, nil, common.NewError("failed to parse udp packet addr").Base(err)
	}
	lengthBuf := [2]byte{}
	if _, err := io.ReadFull(c.Conn, lengthBuf[:]); err != nil {
		return 0, nil, common.NewError("failed to read length")
	}
	length := int(binary.BigEndian.Uint16(lengthBuf[:]))

	crlf := [2]byte{}
	if _, err := io.ReadFull(c.Conn, crlf[:]); err != nil {
		return 0, nil, common.NewError("failed to read crlf")
	}

	if len(payload) < length || length > MaxPacketSize {
		io.CopyN(io.Discard, c.Conn, int64(length)) // drain the rest of the packet
		return 0, nil, common.NewError("incoming packet size is too large")
	}

	if _, err := io.ReadFull(c.Conn, payload[:length]); err != nil {
		return 0, nil, common.NewError("failed to read payload")
	}

	if log.IsDebugEnabled() {
		log.Debug("udp packet from", c.RemoteAddr(), "metadata", addr.String(), "size", length)
	}
	return length, &tunnel.Metadata{
		Address: addr,
	}, nil
}
