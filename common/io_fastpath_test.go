package common

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

// strReader 便于构造测试
type strReader struct {
	r *strings.Reader
}

func (s *strReader) Read(p []byte) (int, error) { return s.r.Read(p) }

// tls 回退顺序（先 StopBuffering 后 Rewind）必须仍能完整回放
func TestFastPathRewindAfterStopBuffering(t *testing.T) {
	full := "GET /fallback HTTP/1.1\r\nHost: x\r\n\r\nBODY"
	src := &strReader{strings.NewReader(full)}
	r := &RewindReader{rawReader: src}
	r.SetBufferSize(64)

	buf := make([]byte, 4)
	if _, err := io.ReadFull(r, buf); err != nil { // 嗅探 "GET "
		t.Fatal(err)
	}
	r.StopBuffering() // tls 顺序：先停缓冲
	r.Rewind()        // 再回放
	if r.fastPath.Load() {
		t.Fatal("rewind must disable fastPath")
	}

	rest, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != full {
		t.Fatalf("replay after stop-buffering incomplete: %q", rest)
	}
	// 回放完毕 + buffering 已停：进入快路径
	if !r.fastPath.Load() {
		t.Fatal("fastPath must be enabled after replay drained")
	}
}

// StopBuffering 且未回放：直接进入无锁透传
func TestFastPathAfterStopBufferingNoRewind(t *testing.T) {
	src := &strReader{strings.NewReader("0123456789")}
	r := &RewindReader{rawReader: src}
	r.SetBufferSize(16)
	buf := make([]byte, 2)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatal(err)
	}
	r.StopBuffering()
	if !r.fastPath.Load() {
		t.Fatal("fastPath must be enabled after StopBuffering without rewind")
	}
	rest, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "23456789" {
		t.Fatalf("passthrough content mismatch: %q", rest)
	}
}

// Release 后进入快路径且缓冲被释放
func TestFastPathAfterRelease(t *testing.T) {
	src := &strReader{strings.NewReader("abcdef")}
	r := &RewindReader{rawReader: src}
	r.SetBufferSize(16)
	buf := make([]byte, 2)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatal(err)
	}
	r.StopBuffering()
	r.Release()
	if !r.fastPath.Load() || r.buf != nil {
		t.Fatal("release must free buffer and enable fastPath")
	}
	rest, err := io.ReadAll(r)
	if err != nil || string(rest) != "cdef" {
		t.Fatalf("post-release passthrough broken: %q %v", rest, err)
	}
}

// 缓冲硬上限：超过 bufferSize*32 后停止追加，防恶意超大请求撑爆缓冲
func TestRewindBufferHardCap(t *testing.T) {
	src := &strReader{strings.NewReader(strings.Repeat("A", 4096))}
	r := &RewindReader{rawReader: src}
	r.SetBufferSize(16) // 硬上限 = 512

	buf := make([]byte, 64)
	total := 0
	for total < 576 { // 越过硬上限（512）后再读一笔
		n, err := r.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		total += n
	}
	if r.buffering {
		t.Fatal("buffering must stop at hard cap")
	}
	if len(r.buf) != 512 {
		t.Fatalf("buffer must be capped at 512, got %d", len(r.buf))
	}
	if total != 576 {
		t.Fatalf("passthrough after cap must continue, got %d", total)
	}
}

func BenchmarkRewindReadFastPath(b *testing.B) {
	payload := bytes.Repeat([]byte("z"), 32*1024)
	buf := make([]byte, 4096)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		r := &RewindReader{rawReader: bytes.NewReader(payload)}
		r.SetBufferSize(64)
		r.StopBuffering() // 进入快路径
		b.StartTimer()
		for {
			if _, err := r.Read(buf); err != nil {
				break
			}
		}
	}
}

func BenchmarkRewindReadLockedPath(b *testing.B) {
	payload := bytes.Repeat([]byte("z"), 32*1024)
	buf := make([]byte, 4096)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		r := &RewindReader{rawReader: bytes.NewReader(payload)}
		r.SetBufferSize(64)
		// buffering 保持开启且从未 StopBuffering：全程走加锁路径
		// （硬上限 2KB 后停止追加，不影响锁路径）
		b.StartTimer()
		for {
			if _, err := r.Read(buf); err != nil {
				break
			}
		}
	}
}
