package shadowtls

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// 畸形超大记录头（length 超过 RFC 上限）必须被拒绝且不按声明长度分配内存
func TestVerifiedConnRejectsOversizedRecord(t *testing.T) {
	serverRandom := make([]byte, tlsRandomSize)
	rand.Read(serverRandom)
	password := "secret"

	serverWrite := hmac.New(sha1.New, []byte(password))
	hmacReset(serverWrite, serverRandom, 'S')
	serverRead := hmac.New(sha1.New, []byte(password))
	hmacReset(serverRead, serverRandom, 'C')

	rawServer, rawPeer := net.Pipe()
	defer rawServer.Close()
	defer rawPeer.Close()
	vc := newVerifiedConn(rawServer, serverWrite, serverRead)

	// 声明 0xFFFF（65535）长度：远超 2^14+2048 的合法上限
	header := make([]byte, tlsHeaderSize)
	header[0], header[1], header[2] = recordApplicationData, 3, 3
	binary.BigEndian.PutUint16(header[3:], 0xFFFF)
	go func() {
		rawPeer.Write(header)
		// 服务端会回 alert（31 字节），读掉以免阻塞
		buf := make([]byte, 64)
		_ = rawPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.ReadFull(rawPeer, buf)
	}()

	buf := make([]byte, 64)
	err := error(nil)
	for {
		_, err = vc.Read(buf)
		if err != nil {
			break
		}
	}
	if err == nil {
		t.Fatal("oversized record must be rejected")
	}
}

// 合法上限内的帧（2^14+2048 边界内）必须能正常读出（TLS 1.3 密文可达
// 16639+，16384 硬截会误杀合法记录）
func TestVerifiedConnAcceptsLargeLegalRecord(t *testing.T) {
	serverRandom := make([]byte, tlsRandomSize)
	rand.Read(serverRandom)
	password := "secret"

	serverWrite := hmac.New(sha1.New, []byte(password))
	hmacReset(serverWrite, serverRandom, 'S')
	serverRead := hmac.New(sha1.New, []byte(password))
	hmacReset(serverRead, serverRandom, 'C')

	rawServer, rawPeer := net.Pipe()
	defer rawServer.Close()
	defer rawPeer.Close()
	vc := newVerifiedConn(rawServer, serverWrite, serverRead)

	clientChain := hmac.New(sha1.New, []byte(password))
	hmacReset(clientChain, serverRandom, 'C')

	// 2^14+2048-hmacSize 的 payload：记录长度恰为合法上限
	payload := make([]byte, maxReadRecordLength-hmacSize)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	frameHeader := make([]byte, tlsHMACHeaderSize)
	frameHeader[0], frameHeader[1], frameHeader[2] = recordApplicationData, 3, 3
	binary.BigEndian.PutUint16(frameHeader[3:], uint16(hmacSize+len(payload)))
	clientChain.Write(payload)
	tag := append([]byte(nil), clientChain.Sum(nil)[:hmacSize]...)
	clientChain.Write(tag)
	copy(frameHeader[tlsHeaderSize:], tag)
	go func() {
		rawPeer.Write(frameHeader)
		rawPeer.Write(payload)
	}()

	got := make([]byte, len(payload))
	total := 0
	for total < len(payload) {
		n, err := vc.Read(got[total:])
		if err != nil {
			t.Fatalf("read legal max-size record failed at %d: %v", total, err)
		}
		total += n
	}
	if !hmac.Equal(got, payload) {
		t.Fatal("large record payload mismatch")
	}
}

// 稳态读帧基准：16KB 大帧连续读取，观察 allocs/op（复用后应为 0）
func BenchmarkVerifiedConnReadFrame(b *testing.B) {
	serverRandom := make([]byte, tlsRandomSize)
	rand.Read(serverRandom)
	password := "secret"

	serverWrite := hmac.New(sha1.New, []byte(password))
	hmacReset(serverWrite, serverRandom, 'S')
	serverRead := hmac.New(sha1.New, []byte(password))
	hmacReset(serverRead, serverRandom, 'C')

	// 用 TCP 回环对替代 net.Pipe：内核缓冲吸收背压，写协程不阻塞
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	// 顺序拨号+接受（先 Accept 后 Dial 会自锁）
	peerConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	serverConn, err := ln.Accept()
	if err != nil {
		peerConn.Close()
		b.Fatal(err)
	}
	defer peerConn.Close()
	defer serverConn.Close()
	vc := newVerifiedConn(serverConn, serverWrite, serverRead)

	clientChain := hmac.New(sha1.New, []byte(password))
	hmacReset(clientChain, serverRandom, 'C')

	framePayload := make([]byte, 16*1024)

	stop := make(chan struct{})
	go func() {
		defer peerConn.Close()
		// 每帧重算 tag：链C 随帧推进，复用旧 tag 会在第二帧起验证失败
		frameHeader := make([]byte, tlsHMACHeaderSize)
		for {
			select {
			case <-stop:
				return
			default:
			}
			frameHeader[0], frameHeader[1], frameHeader[2] = recordApplicationData, 3, 3
			binary.BigEndian.PutUint16(frameHeader[3:], uint16(hmacSize+len(framePayload)))
			clientChain.Write(framePayload)
			tag := append([]byte(nil), clientChain.Sum(nil)[:hmacSize]...)
			clientChain.Write(tag)
			copy(frameHeader[tlsHeaderSize:], tag)
			// 写超时自恢复：reader 停止消费后写协程不会永久悬挂
			_ = peerConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if _, err := peerConn.Write(frameHeader); err != nil {
				return
			}
			if _, err := peerConn.Write(framePayload); err != nil {
				return
			}
		}
	}()
	b.Cleanup(func() { close(stop) })

	buf := make([]byte, len(framePayload))
	b.SetBytes(int64(len(framePayload)))
	b.ReportAllocs()
	b.ResetTimer()
	total := 0
	for i := 0; i < b.N; i++ {
		n, err := vc.Read(buf)
		if err != nil {
			b.Fatal(err)
		}
		total += n
	}
	_ = total
}
