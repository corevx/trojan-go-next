package mux

import (
	"io"
	"math/rand"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/tunnel"
)

type stickyConn struct {
	tunnel.Conn
	synQueue chan []byte
	finQueue chan []byte
}

// drainQueues 非阻塞排空粘合队列（sendLoop 单写者，顺序保持 syn→payload→fin）
func (c *stickyConn) drainQueues() (syn [][]byte, fin [][]byte) {
	for {
		select {
		case header := <-c.synQueue:
			syn = append(syn, header)
			continue
		default:
		}
		break
	}
	for {
		select {
		case header := <-c.finQueue:
			fin = append(fin, header)
			continue
		default:
		}
		break
	}
	return
}

func (c *stickyConn) Close() error {
	const maxPaddingLength = 512
	padding := [maxPaddingLength + 8]byte{'A', 'B', 'C', 'D', 'E', 'F'} // for debugging
	syn, fin := c.drainQueues()
	buf := make([]byte, 0, len(padding)+16)
	for _, header := range syn {
		buf = append(buf, header...)
	}
	buf = append(buf, padding[:rand.Intn(maxPaddingLength)]...)
	for _, header := range fin {
		buf = append(buf, header...)
	}
	_, err := c.Conn.Write(buf)
	if err != nil {
		log.Debug("failed to write padding on close", err.Error())
	}
	return c.Conn.Close()
}

// trySendQueue sends header to the channel non-blockingly.
// If the channel is full, it discards the oldest entry and retries.
func trySendQueue(ch chan []byte, header []byte) {
	select {
	case ch <- header:
	default:
		select {
		case <-ch: // discard oldest
		default:
		}
		ch <- header
	}
}

// isMuxControlHeader 判定是否为 smux 的 SYN/FIN 控制帧头（8 字节，应与
// 后续 payload 粘合而非单独上线）
func isMuxControlHeader(header []byte) bool {
	return len(header) == 8 && (header[0] == 1 || header[0] == 2) && (header[1] == 0 || header[1] == 1)
}

func (c *stickyConn) Write(p []byte) (int, error) {
	if isMuxControlHeader(p) {
		// THE CONTENT OF THE BUFFER MIGHT CHANGE
		// NEVER STORE THE POINTER TO HEADER, COPY THE HEADER INSTEAD
		header := make([]byte, 8)
		copy(header, p)
		if p[1] == 0 { // cmdSYN
			trySendQueue(c.synQueue, header)
		} else { // cmdFIN
			trySendQueue(c.finQueue, header)
		}
		return 8, nil
	}
	syn, fin := c.drainQueues()
	if len(syn) == 0 && len(fin) == 0 {
		// 稳态快路径：无待粘合帧头，跳过聚合分配与拷贝
		return c.Conn.Write(p)
	}
	_, err := c.Conn.Write(c.aggregate(syn, fin, [][]byte{p}))
	return len(p), err
}

// writeBuffersConn 与 fork 版 smux sendLoop 探测的匿名接口约定一致：
// 实现了 WriteBuffers 的连接可以走 scatter-gather 向量写
type writeBuffersConn interface {
	WriteBuffers(v [][]byte) (int, error)
}

// vecLen 计算向量总字节数
func vecLen(v [][]byte) int {
	total := 0
	for _, b := range v {
		total += len(b)
	}
	return total
}

// WriteBuffers 支持向量写：smux 定制版 sendLoop 会对实现本方法的连接走
// scatter-gather 快路径。SYN/FIN 控制帧头语义与 Write 一致（入队粘合；
// smux 向量路径固定为 [8B 帧头, 帧数据]，SYN/FIN 帧数据为空）；数据帧把
// 队列中待粘合的帧头作为额外向量段一并写出，底层不支持向量写时退化为
// 聚合单次写。返回值为输入向量实际被消费的字节数（粘合帧头不计入，
// smux 按 n-8 记账）
func (c *stickyConn) WriteBuffers(v [][]byte) (int, error) {
	inputLen := vecLen(v)
	if len(v) >= 1 && isMuxControlHeader(v[0]) && vecLen(v[1:]) == 0 {
		header := make([]byte, 8)
		copy(header, v[0])
		if v[0][1] == 0 { // cmdSYN
			trySendQueue(c.synQueue, header)
		} else { // cmdFIN
			trySendQueue(c.finQueue, header)
		}
		return inputLen, nil
	}

	syn, fin := c.drainQueues()
	if len(syn) == 0 && len(fin) == 0 {
		if wb, ok := c.Conn.(writeBuffersConn); ok {
			return c.writeBuffersClamped(wb, v, inputLen)
		}
		return c.Conn.Write(c.aggregate(nil, nil, v))
	}
	vec := make([][]byte, 0, len(syn)+len(v)+len(fin))
	vec = append(vec, syn...)
	vec = append(vec, v...)
	vec = append(vec, fin...)
	if wb, ok := c.Conn.(writeBuffersConn); ok {
		return c.writeBuffersClamped(wb, vec, inputLen)
	}
	return c.Conn.Write(c.aggregate(syn, fin, v))
}

// writeBuffersClamped 调用底层向量写，并把返回值钳制在调用方输入字节数内
// （粘合帧头多写的字节不得计入 smux 记账）
func (c *stickyConn) writeBuffersClamped(wb writeBuffersConn, v [][]byte, inputLen int) (int, error) {
	n, err := wb.WriteBuffers(v)
	if n > inputLen {
		n = inputLen
	}
	if n < 0 {
		n = 0
	}
	return n, err
}

// aggregate 将已排空的帧头与 payload 向量依序聚合为单块缓冲
func (c *stickyConn) aggregate(syn, fin [][]byte, payload [][]byte) []byte {
	size := vecLen(payload) + 16
	for _, header := range syn {
		size += len(header)
	}
	for _, header := range fin {
		size += len(header)
	}
	buf := make([]byte, 0, size)
	for _, header := range syn {
		buf = append(buf, header...)
	}
	for _, part := range payload {
		buf = append(buf, part...)
	}
	for _, header := range fin {
		buf = append(buf, header...)
	}
	return buf
}

// NewStickyConn wraps a tunnel.Conn so that smux frame headers are stuck to
// the following payload, mitigating smux fingerprinting on the wire. It is
// used by both the mux client and the reverse tunnel client.
func NewStickyConn(conn tunnel.Conn) *stickyConn {
	return &stickyConn{
		Conn:     conn,
		synQueue: make(chan []byte, 128),
		finQueue: make(chan []byte, 128),
	}
}

type Conn struct {
	rwc io.ReadWriteCloser
	tunnel.Conn
}

func (c *Conn) Read(p []byte) (int, error) {
	return c.rwc.Read(p)
}

func (c *Conn) Write(p []byte) (int, error) {
	return c.rwc.Write(p)
}

// WriteBuffers 透传向量写（若底层 rwc 支持）
func (c *Conn) WriteBuffers(v [][]byte) (int, error) {
	if wb, ok := c.rwc.(writeBuffersConn); ok {
		return wb.WriteBuffers(v)
	}
	return common.WriteBuffers(c.rwc, v)
}

func (c *Conn) Close() error {
	return c.rwc.Close()
}
