package vmess

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/textproto"
	"net/url"
	"sync"

	"github.com/metacubex/http"
	"github.com/metacubex/randv2"
)

type httpConn struct {
	net.Conn
	cfg        *HTTPConfig
	readMu     sync.Mutex
	reader     *bufio.Reader
	pendingErr error
	rhandshake bool
	whandshake bool
}

type HTTPConfig struct {
	Method  string
	Host    string
	Path    []string
	Headers map[string][]string
}

// Read implements net.Conn.Read()
func (hc *httpConn) Read(b []byte) (int, error) {
	hc.readMu.Lock()
	defer hc.readMu.Unlock()

	if hc.rhandshake {
		if hc.reader != nil {
			n, err := hc.reader.Read(b)
			if hc.reader.Buffered() == 0 {
				if err == nil {
					_, hc.pendingErr = hc.reader.Read(nil)
				}
				hc.reader = nil
			}
			return n, err
		}
		if hc.pendingErr != nil {
			err := hc.pendingErr
			hc.pendingErr = nil
			return 0, err
		}
		if len(b) == 0 {
			return 0, nil
		}
		return hc.Conn.Read(b)
	}

	br := bufio.NewReader(hc.Conn)
	reader := textproto.NewReader(br)
	// First line: GET /index.html HTTP/1.0
	if _, err := reader.ReadLine(); err != nil {
		return 0, err
	}

	if _, err := reader.ReadMIMEHeader(); err != nil {
		return 0, err
	}

	hc.rhandshake = true
	if br.Buffered() > 0 {
		n, err := br.Read(b)
		if br.Buffered() > 0 {
			hc.reader = br
		} else if err == nil {
			_, hc.pendingErr = br.Read(nil)
		}
		return n, err
	}
	if _, pendingErr := br.Read(nil); pendingErr != nil {
		return 0, pendingErr
	}
	if len(b) == 0 {
		return 0, nil
	}
	return hc.Conn.Read(b)
}

// Write implements io.Writer.
func (hc *httpConn) Write(b []byte) (int, error) {
	if hc.whandshake {
		return hc.Conn.Write(b)
	}

	path := "/"
	if len(hc.cfg.Path) > 0 {
		path = hc.cfg.Path[randv2.IntN(len(hc.cfg.Path))]
	}

	host := hc.cfg.Host
	if header := hc.cfg.Headers["Host"]; len(header) != 0 {
		host = header[randv2.IntN(len(header))]
	}

	req := http.Request{
		Method: hc.cfg.Method, // default is GET
		Host:   host,
		URL:    &url.URL{Scheme: "http", Host: host, Path: path},
		Header: make(http.Header),
		Body:   io.NopCloser(bytes.NewReader(b)),
	}
	for key, list := range hc.cfg.Headers {
		if len(list) > 0 {
			req.Header.Set(key, list[randv2.IntN(len(list))])
		}
	}
	req.ContentLength = int64(len(b))
	if err := req.Write(hc.Conn); err != nil {
		return 0, err
	}
	hc.whandshake = true
	return len(b), nil
}

func (hc *httpConn) Close() error {
	return hc.Conn.Close()
}

func StreamHTTPConn(conn net.Conn, cfg *HTTPConfig) net.Conn {
	return &httpConn{
		Conn: conn,
		cfg:  cfg,
	}
}
