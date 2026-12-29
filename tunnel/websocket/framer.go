package websocket

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/p4gefau1t/trojan-go/common"
)

// ---------------------------------------------------------------------------
// 轻量 RFC6455 帧编解码器：替换 golang.org/x/net/websocket 传输实现。
// 收益：客户端每帧 crypto/rand 系统调用改为每 1KB 掩码密钥一次；逐字节
// XOR 掩码改为字级掩码；服务端不再经由 http.Hijack 伪 writer。
// 协议面 100% 兼容：标准握手（Sec-WebSocket-Key/Accept）、text/binary 数据
// 帧（兼容 x/net 旧客户端的 text 帧与旧服务端的 binary 帧）、ping/pong/
// close 控制帧、分片消息聚合；不发数据的旧对端与 CDN/反代无感知。
// ---------------------------------------------------------------------------

const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

// websocketGUID RFC6455 §1.3 固定 GUID
const websocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// maxMessageSize 单帧/聚合消息上限：畸形声明长度不再触发按值分配
const maxMessageSize = 16 << 20

// maskPoolSize 掩码密钥池字节数：每帧消耗 4 字节，一次 crypto/rand 服务
// 1024 帧（原实现每帧一次系统调用）
const maskPoolSize = 4096

// computeAcceptKey RFC6455 §4.2.2：base64(SHA1(key + GUID))
func computeAcceptKey(nonce string) string {
	h := sha1.New()
	_, _ = h.Write([]byte(nonce + websocketGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// maskXOR 字级 XOR 掩码（大端序安全：按字节旋转让 word 掩码对齐自然成立）
func maskXOR(payload []byte, key [4]byte, pos int) {
	for i := range payload {
		payload[i] ^= key[(pos+i)&3]
	}
}

type wsFrameConn struct {
	net.Conn
	reader       *bufio.Reader // 读缓冲：帧头/掩码/载荷合并为少数系统调用
	readMu       sync.Mutex    // 序列化读（Read 与 Close 的收尾读）
	writeMu      sync.Mutex
	isClient     bool
	pending      []byte // 上一帧超出调用方缓冲的剩余 payload
	readClosed   atomic.Bool
	writeScratch []byte // 客户端帧掩码暂存（写锁内复用，避免每帧分配）

	// maskPool 客户端帧掩码密钥池（conn 建立时一次随机填充）
	maskPool []byte
	maskPos  int
}

var _ net.Conn = (*wsFrameConn)(nil)

func newWSFrameConn(conn net.Conn, isClient bool) (*wsFrameConn, error) {
	c := &wsFrameConn{
		Conn:     conn,
		reader:   bufio.NewReaderSize(conn, 16384),
		isClient: isClient,
	}
	if isClient {
		c.maskPool = make([]byte, maskPoolSize)
		if _, err := rand.Read(c.maskPool); err != nil {
			return nil, common.NewError("websocket failed to generate mask key pool").Base(err)
		}
	}
	return c, nil
}

func (c *wsFrameConn) nextMaskKey() [4]byte {
	if c.maskPos+4 > len(c.maskPool) {
		// 池耗尽：补填（一次系统调用继续服务千帧）
		_, _ = rand.Read(c.maskPool)
		c.maskPos = 0
	}
	var key [4]byte
	copy(key[:], c.maskPool[c.maskPos:])
	c.maskPos += 4
	return key
}

// wsFrameHeader 解析后的帧头。masked 决定读侧是否需要解掩码——它来自
// 线上帧的 MASK 位（客户端→服务端帧恒为 1），与本地角色无关
type wsFrameHeader struct {
	opcode  byte
	fin     bool
	masked  bool
	length  int64
	maskKey [4]byte
}

func (c *wsFrameConn) readMessageHeader() (wsFrameHeader, error) {
	var h wsFrameHeader
	var header [2]byte
	if _, err := io.ReadFull(c.reader, header[:]); err != nil {
		return h, err
	}
	h.fin = header[0]&0x80 != 0
	h.opcode = header[0] & 0x0F
	h.masked = header[1]&0x80 != 0
	// RSV 位必须为 0（未协商任何扩展，RFC6455 §5.2）；非零即协议违规
	if header[0]&0x70 != 0 {
		return h, common.NewError("websocket reserved bits set")
	}
	h.length = int64(header[1] & 0x7F)
	switch h.length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.reader, ext[:]); err != nil {
			return h, err
		}
		h.length = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.reader, ext[:]); err != nil {
			return h, err
		}
		h.length = int64(binary.BigEndian.Uint64(ext[:]))
	}
	if h.length < 0 || h.length > maxMessageSize {
		return h, common.NewError("websocket frame too large: " + strconv.FormatInt(h.length, 10))
	}
	if h.masked {
		if _, err := io.ReadFull(c.reader, h.maskKey[:]); err != nil {
			return h, err
		}
	}
	return h, nil
}

func (c *wsFrameConn) writeControlFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.writeControlFrameLocked(opcode, payload)
}

func (c *wsFrameConn) writeControlFrameLocked(opcode byte, payload []byte) error {
	if len(payload) > 125 {
		payload = payload[:125] // 控制帧 payload ≤ 125（RFC6455 §5.5）
	}
	var header [2]byte
	header[0] = 0x80 | opcode // FIN + opcode
	if c.isClient {
		key := c.nextMaskKey()
		var headerBuf [6]byte
		headerBuf[0], headerBuf[1] = header[0], 0x80|byte(len(payload))
		copy(headerBuf[2:6], key[:])
		masked := append([]byte(nil), payload...)
		maskXOR(masked, key, 0)
		if _, err := c.Conn.Write(headerBuf[:6]); err != nil {
			return err
		}
		_, err := c.Conn.Write(masked)
		return err
	}
	header[1] = byte(len(payload))
	if _, err := c.Conn.Write(header[:2]); err != nil {
		return err
	}
	_, err := c.Conn.Write(payload)
	return err
}

// Read 交付下一个数据消息的 payload（自动处理 ping/pong/close 控制帧与
// 分片聚合；text 与 binary 帧均作为数据交付——兼容 x/net 旧客户端默认
// text 帧的历史行为）
func (c *wsFrameConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	if c.readClosed.Load() {
		return 0, io.EOF
	}

	messageOp := byte(0xFF) // 进行中的分片消息类型（0xFF 表示无）
	var message []byte      // 分片聚合缓冲（仅在出现分片时分配）
	for {
		h, err := c.readMessageHeader()
		if err != nil {
			return 0, err
		}

		switch h.opcode {
		case opPing, opPong, opClose:
			// 控制帧禁止分片且 payload 必须 ≤ 125（RFC6455 §5.5），防畸形帧与大分配
			if !h.fin {
				return 0, common.NewError("websocket fragmented control frame")
			}
			if h.length > 125 {
				return 0, common.NewError("websocket control frame too large")
			}
			payload := make([]byte, h.length)
			if _, err := io.ReadFull(c.reader, payload); err != nil {
				return 0, err
			}
			if h.masked {
				maskXOR(payload, h.maskKey, 0)
			}
			switch h.opcode {
			case opPing:
				_ = c.writeControlFrame(opPong, payload)
			case opClose:
				c.readClosed.Store(true)
				_ = c.writeControlFrame(opClose, nil)
				return 0, io.EOF
			}
			continue

		case opText, opBinary:
			if messageOp != 0xFF {
				return 0, common.NewError("websocket unexpected new data frame during fragmented message")
			}
			if h.fin {
				// 常规单帧：直接读入调用方缓冲，零拷贝。返回值必须是
				// 实际交付的字节数（p 小于帧长时剩余进入 pending，
				// 谎报 h.length 会让 io.ReadFull 错误推进、流错位）
				n, err := c.readFramePayload(p, h, 0)
				return n, err
			}
			// 分片首帧：进入聚合
			messageOp = h.opcode
			message = make([]byte, h.length)
			if _, err := c.readFramePayload(message, h, 0); err != nil {
				return 0, err
			}

		case opContinuation:
			if messageOp == 0xFF {
				return 0, common.NewError("websocket continuation without initial frame")
			}
			if len(message)+int(h.length) > maxMessageSize {
				return 0, common.NewError("websocket fragmented message too large")
			}
			start := len(message)
			message = append(message, make([]byte, h.length)...)
			if _, err := c.readFramePayload(message[start:], h, 0); err != nil {
				return 0, err
			}
			if h.fin {
				n := copy(p, message)
				if n < len(message) {
					c.pending = message[n:]
				}
				return n, nil
			}

		default:
			return 0, common.NewError("websocket unknown opcode " + strconv.Itoa(int(h.opcode)))
		}
	}
}

// readFramePayload 读入一帧 payload 并按需解掩码（masked 来自帧头 MASK 位，
// 与本地角色无关）；maskPos 为掩码相位（RFC 6455 §5.3：掩码按帧生效，
// 每帧 payload 从相位 0 重新开始）
func (c *wsFrameConn) readFramePayload(p []byte, h wsFrameHeader, maskPos int) (int, error) {
	if int64(len(p)) < h.length {
		// 调用方缓冲不足：读入临时缓冲（后续经 pending 交付）
		buf := make([]byte, h.length)
		if _, err := io.ReadFull(c.reader, buf); err != nil {
			return 0, err
		}
		if h.masked {
			maskXOR(buf, h.maskKey, maskPos)
		}
		n := copy(p, buf)
		c.pending = buf[n:]
		return n, nil
	}
	if _, err := io.ReadFull(c.reader, p[:h.length]); err != nil {
		return 0, err
	}
	if h.masked {
		maskXOR(p[:h.length], h.maskKey, maskPos)
	}
	return int(h.length), nil
}

// encodeBinaryHeader encodes a FIN binary frame header into header and returns
// the header length excluding the optional 4-byte masking key.
func encodeBinaryHeader(header *[14]byte, length int, masked bool) int {
	header[0] = 0x80 | opBinary
	pos := 2
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	switch {
	case length <= 125:
		header[1] = maskBit | byte(length)
	case length <= 0xFFFF:
		header[1] = maskBit | 126
		binary.BigEndian.PutUint16(header[pos:], uint16(length))
		pos += 2
	default:
		header[1] = maskBit | 127
		binary.BigEndian.PutUint64(header[pos:], uint64(length))
		pos += 8
	}
	return pos
}

// Write 将 p 作为单个 FIN 置位的 binary 数据帧写出；客户端帧按 RFC6455
// 掩码（掩码密钥取自池）。数据不经中间拷贝直接分块掩码写出
func (c *wsFrameConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	// 最大头长：2 + 8(64bit len) + 4(掩码) = 14
	var header [14]byte
	length := len(p)
	pos := encodeBinaryHeader(&header, length, c.isClient)

	if !c.isClient {
		// 服务端帧不掩码：头+载荷一次向量写
		if _, err := common.WriteBuffers(c.Conn, [][]byte{header[:pos], p}); err != nil {
			return 0, err
		}
		return length, nil
	}

	key := c.nextMaskKey()
	copy(header[pos:], key[:])
	pos += 4
	// 载荷拷入写锁内复用的暂存缓冲整体掩码后单次写出（一次系统调用；
	// 调用方原缓冲不受污染）。暂存按需增长，稳态零分配
	if cap(c.writeScratch) < length {
		c.writeScratch = make([]byte, length)
	}
	scratch := c.writeScratch[:length]
	copy(scratch, p)
	maskXOR(scratch, key, 0)

	if _, err := common.WriteBuffers(c.Conn, [][]byte{header[:pos], scratch}); err != nil {
		return 0, err
	}
	return length, nil
}

// WriteBuffers writes v as a single unmasked FIN binary RFC6455 frame on the
// server side (preserving scatter-gather), returning payload bytes written
// (excluding the frame header). Client frames fall back to per-slice masked Write.
func (c *wsFrameConn) WriteBuffers(v [][]byte) (int, error) {
	if c.isClient {
		// 客户端帧需掩码，退化为逐段写
		total := 0
		for _, b := range v {
			n, err := c.Write(b)
			total += n
			if err != nil {
				return total, err
			}
		}
		return total, nil
	}
	var totalLen int
	for _, b := range v {
		totalLen += len(b)
	}
	if totalLen == 0 {
		return 0, nil
	}
	var header [14]byte
	pos := encodeBinaryHeader(&header, totalLen, false)
	bufs := make([][]byte, 0, len(v)+1)
	bufs = append(bufs, header[:pos])
	bufs = append(bufs, v...)

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n, err := common.WriteBuffers(c.Conn, bufs)
	if n <= pos {
		return 0, err
	}
	written := n - pos
	if written > totalLen {
		written = totalLen
	}
	return written, err
}

// Close 发送 close 帧（尽力而为）并关闭底层连接
func (c *wsFrameConn) Close() error {
	c.writeMu.Lock()
	if !c.readClosed.Load() {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(time.Second))
		_ = c.writeControlFrameLocked(opClose, nil)
	}
	err := c.Conn.Close()
	c.writeMu.Unlock()
	return err
}

// ---------------------------------------------------------------------------
// 握手
// ---------------------------------------------------------------------------

// serverHandshake 完成服务端 WS 握手：请求已解析并通过路径/Upgrade 校验，
// 发送 101 Switching Protocols 并返回帧连接
func serverHandshake(conn net.Conn, req *http.Request) (*wsFrameConn, error) {
	key := strings.TrimSpace(req.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		// 缺 Sec-WebSocket-Key：按 RFC 拒绝（400），防畸形请求挂死接受路径
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"))
		return nil, common.NewError("websocket handshake missing Sec-WebSocket-Key")
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + computeAcceptKey(key) + "\r\n\r\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		return nil, common.NewError("websocket failed to write handshake response").Base(err)
	}
	return newWSFrameConn(conn, false)
}

// clientHandshake 发起 WS 握手：与 x/net/websocket 旧版服务端（旧 trojan-go
// 部署）的校验点完全兼容（Upgrade/Connection/Key/Version/Origin 头齐全，
// Accept 校验一致）
func clientHandshake(conn net.Conn, hostname, path string) (*wsFrameConn, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, common.NewError("websocket failed to generate handshake nonce").Base(err)
	}
	key := base64.StdEncoding.EncodeToString(nonce)

	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + hostname + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Origin: https://" + hostname + "\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, common.NewError("websocket failed to write handshake request").Base(err)
	}

	// 读响应：bufio 可能预读流式帧数据，经 prefixConn 补回
	br := bufio.NewReader(conn)
	//nolint:bodyclose // 101 Switching Protocols 的 body 就是连接本身，随 wsFrameConn 生命周期关闭
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		return nil, common.NewError("websocket failed to read handshake response").Base(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols ||
		strings.ToLower(resp.Header.Get("Upgrade")) != "websocket" {
		return nil, common.NewError("websocket handshake rejected, status: " + strconv.Itoa(resp.StatusCode))
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != computeAcceptKey(key) {
		return nil, common.NewError("websocket handshake accept key mismatch")
	}

	var underlying = conn
	if n := br.Buffered(); n > 0 {
		prefix := make([]byte, n)
		readN, _ := io.ReadFull(br, prefix)
		underlying = &prefixConn{Conn: conn, prefix: prefix[:readN]}
	}
	return newWSFrameConn(underlying, true)
}

// prefixConn 先补发缓冲残留再透传底层连接
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}
