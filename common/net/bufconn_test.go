package net

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	stdnet "net"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	"github.com/stretchr/testify/require"
)

type dataAndErrConn struct {
	stdnet.Conn
	data    []byte
	err     error
	reads   int
	blockCh chan struct{}
}

func (c *dataAndErrConn) Read(p []byte) (int, error) {
	c.reads++
	if c.reads == 1 {
		n := copy(p, c.data)
		return n, c.err
	}
	<-c.blockCh
	return 0, io.EOF
}

func TestBufferedConn_ReleasesReaderOnRelayAndDrain(t *testing.T) {
	t.Run("ReaderReplaceable releases empty reader", func(t *testing.T) {
		c1, c2 := stdnet.Pipe()
		defer c1.Close()
		defer c2.Close()

		bc := NewBufferedConn(c1)
		require.NotNil(t, bc.r)
		require.True(t, bc.ReaderReplaceable())
		require.Nil(t, bc.r, "ReaderReplaceable must release empty bufio.Reader")
		require.Equal(t, 0, bc.Buffered())
		require.ErrorIs(t, bc.UnreadByte(), bufio.ErrInvalidUnreadByte)
	})

	t.Run("ReadCached copies buffered bytes and releases reader without aliasing", func(t *testing.T) {
		payload := []byte("TLS-ClientHello-Payload-12345")
		bc := NewBufferedConn(&testReaderConn{Reader: bytes.NewReader(append(append([]byte{}, payload...), []byte("-tail")...))})

		peeked, err := bc.Peek(len(payload))
		require.NoError(t, err)
		require.Equal(t, payload, peeked)
		require.False(t, bc.ReaderReplaceable())

		cached := bc.ReadCached()
		require.NotNil(t, cached)
		defer cached.Release()
		require.Nil(t, bc.r, "ReadCached must release bufio.Reader immediately when no error is pending")
		require.True(t, bc.ReaderReplaceable())
		require.Equal(t, append(append([]byte{}, payload...), []byte("-tail")...), cached.Bytes())
	})

	t.Run("blocked Peek prevents concurrent ReaderReplaceable from releasing or racing", func(t *testing.T) {
		c1, c2 := stdnet.Pipe()
		defer c1.Close()
		defer c2.Close()

		bc := NewBufferedConn(c1)
		peekDone := make(chan struct{})
		var peeked []byte
		var peekErr error
		go func() {
			defer close(peekDone)
			peeked, peekErr = bc.Peek(1)
		}()

		// Wait until Peek is active (inUse > 0) and blocked inside bufio.Reader.fill().
		require.Eventually(t, func() bool {
			bc.mu.Lock()
			inUse := bc.inUse
			bc.mu.Unlock()
			return inUse > 0
		}, 2*time.Second, time.Millisecond)

		// Concurrent ReaderReplaceable / ReadCached MUST NOT release c.r while Peek is blocked!
		require.False(t, bc.ReaderReplaceable())
		require.Nil(t, bc.ReadCached())
		bc.mu.Lock()
		require.NotNil(t, bc.r)
		bc.mu.Unlock()

		// Unblock Peek and verify exact byte without cross-connection corruption.
		_, err := c2.Write([]byte("A"))
		require.NoError(t, err)
		<-peekDone
		require.NoError(t, peekErr)
		require.Equal(t, []byte("A"), peeked)

		// After draining "A", ReaderReplaceable drops c.r cleanly.
		b := make([]byte, 1)
		n, err := bc.Read(b)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.Equal(t, byte('A'), b[0])
		require.True(t, bc.ReaderReplaceable())
		require.Nil(t, bc.r)
	})

	t.Run("pending buffered error is preserved after draining bytes", func(t *testing.T) {
		wantErr := errors.New("underlying read error after data")
		blockCh := make(chan struct{})
		defer close(blockCh)

		raw := &dataAndErrConn{
			data:    []byte("hello"),
			err:     wantErr,
			blockCh: blockCh,
		}
		bc := NewBufferedConn(raw)

		// Peek caches both "hello" and wantErr inside bufio.Reader.
		p, err := bc.Peek(5)
		require.NoError(t, err)
		require.Equal(t, []byte("hello"), p)

		// Reading all 5 bytes drains Buffered() to 0, but wantErr is STILL pending!
		out := make([]byte, 5)
		n, err := bc.Read(out)
		require.NoError(t, err)
		require.Equal(t, 5, n)
		require.Equal(t, []byte("hello"), out)

		// Reader MUST NOT be released while wantErr is pending.
		require.False(t, bc.ReaderReplaceable())
		require.Nil(t, bc.ReadCached())
		require.NotNil(t, bc.r)

		// Next Read MUST return wantErr immediately without calling raw.Read a second time!
		n, err = bc.Read(out)
		require.Equal(t, 0, n)
		require.ErrorIs(t, err, wantErr)
		require.Equal(t, 1, raw.reads)

		// Once wantErr is delivered, reader is released cleanly.
		require.Nil(t, bc.r)
		require.True(t, bc.ReaderReplaceable())
	})

	t.Run("ReadCached preserves pending buffered error", func(t *testing.T) {
		wantErr := errors.New("eof-like err after cached")
		blockCh := make(chan struct{})
		defer close(blockCh)

		raw := &dataAndErrConn{
			data:    []byte("abc"),
			err:     wantErr,
			blockCh: blockCh,
		}
		bc := NewBufferedConn(raw)
		_, err := bc.Peek(3)
		require.NoError(t, err)

		cached := bc.ReadCached()
		require.NotNil(t, cached)
		require.Equal(t, []byte("abc"), cached.Bytes())
		cached.Release()

		// Pending error keeps reader alive until delivered via ReadBuffer/Read.
		require.False(t, bc.ReaderReplaceable())
		rb := buf.NewSize(16)
		defer rb.Release()
		err = bc.ReadBuffer(rb)
		require.ErrorIs(t, err, wantErr)
		require.Equal(t, 1, raw.reads)
		require.Nil(t, bc.r)
		require.True(t, bc.ReaderReplaceable())
	})

	t.Run("Read and ReadBuffer release reader once drained without pending error", func(t *testing.T) {
		c1, c2 := stdnet.Pipe()
		defer c1.Close()
		defer c2.Close()

		go func() {
			_, _ = c2.Write([]byte("hello"))
			_, _ = c2.Write([]byte("world"))
		}()

		bc := NewBufferedConn(c1)
		_, err := bc.Peek(5)
		require.NoError(t, err)

		b := make([]byte, 5)
		n, err := bc.Read(b)
		require.NoError(t, err)
		require.Equal(t, "hello", string(b[:n]))
		require.Nil(t, bc.r, "Read must release bufio.Reader once drained with no pending error")

		rb := buf.NewSize(16)
		defer rb.Release()
		require.NoError(t, bc.ReadBuffer(rb))
		require.Equal(t, "world", string(rb.Bytes()))
		require.Nil(t, bc.r)
	})

	t.Run("post-release Peek, Grow, AppendData, PrependData, Reader never panic", func(t *testing.T) {
		bc := NewBufferedConn(&testReaderConn{Reader: bytes.NewReader([]byte("abcdef"))})
		require.True(t, bc.ReaderReplaceable())
		require.Nil(t, bc.r)

		bc.PrependData([]byte("00"))
		bc.AppendData([]byte("11"))
		bc.Grow(8192)
		require.Equal(t, 8192, bc.Reader().Size())

		got, err := io.ReadAll(bc)
		require.NoError(t, err)
		require.Equal(t, "0011abcdef", string(got))
	})

	t.Run("concurrent connections under -race have zero cross-connection aliasing", func(t *testing.T) {
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				want := bytes.Repeat([]byte{byte('A' + id)}, 32)
				for j := 0; j < 50; j++ {
					bc := NewBufferedConn(&testReaderConn{Reader: bytes.NewReader(want)})
					p, err := bc.Peek(8)
					require.NoError(t, err)
					require.Equal(t, want[:8], p)
					cached := bc.ReadCached()
					require.NotNil(t, cached)
					require.Equal(t, want, cached.Bytes())
					cached.Release()
				}
			}(i)
		}
		wg.Wait()
	})
}

func TestBufferedConn_IdleRelayedFootprint1000(t *testing.T) {
	const count = 1000
	conns := make([]*BufferedConn, count)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	for i := 0; i < count; i++ {
		bc := NewBufferedConn(&testReaderConn{Reader: bytes.NewReader(nil)})
		// Simulate relay handoff via sing/common/bufio.Copy checking ReaderReplaceable().
		require.True(t, bc.ReaderReplaceable())
		conns[i] = bc
	}

	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(conns)

	deltaKiB := int64(after.HeapAlloc-before.HeapAlloc) / 1024
	t.Logf("1000 idle relayed BufferedConns: HeapAlloc delta = %d KiB (%.1f B/conn)", deltaKiB, float64(after.HeapAlloc-before.HeapAlloc)/float64(count))
	// Without releasing 4 KiB bufio.Readers, 1000 conns would retain >= 4000 KiB.
	require.Less(t, deltaKiB, int64(1024), "relayed BufferedConns should not retain 4 KiB bufio.Readers")
}

func BenchmarkBufferedConn_PeekAndRelayRelease(b *testing.B) {
	payload := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		bc := NewBufferedConn(&testReaderConn{Reader: bytes.NewReader(payload)})
		_, _ = bc.Peek(4)
		if cached := bc.ReadCached(); cached != nil {
			cached.Release()
		}
		_ = bc.ReaderReplaceable()
	}
}
