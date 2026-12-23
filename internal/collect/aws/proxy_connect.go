package aws

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
)

// Behind an HTTPS proxy, net/http sends CONNECT on the proxy connection and
// waits for the answer under its own minute (transport.go's connectCtx),
// which no option shortens, and reports a proxy that never answers as a bare
// context error: no connect failure to cap, and three attempts a call. The
// collector bounds that wait itself, at the connection: boundProxyConnect
// wraps every dialled connection, and one whose first bytes written are a
// CONNECT request has until awsConnectTimeout for the proxy's answer to
// start. A direct connection's first bytes are a TLS ClientHello (or, to a
// plain-HTTP endpoint, a request line), so it is never bounded here.
//
// Nor is one to an https:// proxy: its CONNECT travels inside TLS to the
// proxy, so the bytes written are a ClientHello too. There only the probe's
// own bound applies (probeTimeout), which still finds the region unreachable
// when the proxy holds the probe's CONNECT
// (TestHTTPSProxy_HeldConnectIsBoundOnlyByTheProbe), but a call made after a
// probe that got through waits net/http's minute.

// proxyConnectRefused is an HTTPS proxy's answer to CONNECT saying it could
// not reach the endpoint itself. net/http reports a refused CONNECT as a bare
// error carrying the status text, so the transport's hook
// (proxyConnectResponse) types it first.
type proxyConnectRefused struct{ status string }

func (e proxyConnectRefused) Error() string { return "proxy CONNECT refused: " + e.status }

// proxyConnectResponse is the collector transport's OnProxyConnectResponse:
// 502, 503 and 504 are the proxy failing to reach the endpoint, a network
// path fault. Any other answer (407 for missing proxy credentials among
// them) is left to net/http.
func proxyConnectResponse(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return proxyConnectRefused{status: resp.Status}
	}
	return nil
}

// proxyConnectTimeout is a proxy that did not start answering CONNECT within
// the connect timeout. It deliberately does not match os.ErrDeadlineExceeded:
// the SDK's read-timeout wrapper would turn that into a response timeout, an
// error from an endpoint that was reached.
type proxyConnectTimeout struct{ after time.Duration }

func (e proxyConnectTimeout) Error() string {
	return fmt.Sprintf("proxy did not answer CONNECT within %s", e.after)
}

func (e proxyConnectTimeout) Timeout() bool { return true }

// boundProxyConnect wraps dial so every connection it makes bounds a CONNECT
// (proxyConnectConn). A nil dial is net's default dialer.
func boundProxyConnect(dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dial == nil {
		dial = (&net.Dialer{Timeout: awsConnectTimeout}).DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &proxyConnectConn{Conn: conn, window: awsConnectTimeout}, nil
	}
}

// Connection phases of proxyConnectConn.
const (
	phaseUnknown int32 = iota // nothing written yet
	phaseConnect              // CONNECT sent, the proxy's answer not yet started
	phaseOpen                 // anything else: not bounded here
)

// proxyConnectConn is a connection that, if it opens with CONNECT, gives the
// proxy window to start answering. Every read deadline set meanwhile (the
// SDK's read timeout sets one per read) is clamped to that bound.
type proxyConnectConn struct {
	net.Conn
	window   time.Duration
	phase    atomic.Int32
	deadline time.Time // set before phase becomes phaseConnect
}

func (c *proxyConnectConn) Write(p []byte) (int, error) {
	if c.phase.Load() == phaseUnknown {
		if bytes.HasPrefix(p, []byte("CONNECT ")) {
			c.deadline = time.Now().Add(c.window)
			c.phase.Store(phaseConnect)
			if err := c.Conn.SetReadDeadline(c.deadline); err != nil {
				return 0, err
			}
		} else {
			c.phase.Store(phaseOpen)
		}
	}
	return c.Conn.Write(p)
}

func (c *proxyConnectConn) SetReadDeadline(t time.Time) error {
	if c.phase.Load() == phaseConnect && (t.IsZero() || t.After(c.deadline)) {
		t = c.deadline
	}
	return c.Conn.SetReadDeadline(t)
}

func (c *proxyConnectConn) SetDeadline(t time.Time) error {
	if err := c.SetWriteDeadline(t); err != nil {
		return err
	}
	return c.SetReadDeadline(t)
}

func (c *proxyConnectConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.phase.Load() != phaseConnect {
		return n, err
	}
	if n > 0 {
		// The proxy has started answering; from here on its connection is
		// the endpoint's, under the ordinary timeouts.
		c.phase.Store(phaseOpen)
		if derr := c.Conn.SetReadDeadline(time.Time{}); derr != nil && err == nil {
			err = derr
		}
		return n, err
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return n, proxyConnectTimeout{after: c.window}
	}
	return n, err
}
