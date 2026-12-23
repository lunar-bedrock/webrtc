// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package detacheddtls

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/pion/dtls/v4"
	"github.com/pion/dtls/v4/pkg/crypto/selfsign"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/transport/v5/packetio"
	"github.com/pion/webrtc/v5/internal/netconn"
	"github.com/stretchr/testify/require"
)

// testEnd hands datagrams to the Conn registered on it.
type testEnd struct {
	mu        sync.Mutex
	handler   func([]byte) error
	ready     chan struct{}
	readyOnce sync.Once
	armed     bool
	delivered chan struct{}
}

func newTestEnd() *testEnd {
	return &testEnd{
		ready:     make(chan struct{}),
		delivered: make(chan struct{}, 1),
	}
}

func (e *testEnd) setHandler(handler func([]byte) error) func() {
	e.mu.Lock()
	e.handler = handler
	e.mu.Unlock()
	if handler != nil {
		e.readyOnce.Do(func() { close(e.ready) })
	}

	return func() {}
}

func (e *testEnd) armDelivery() {
	e.mu.Lock()
	e.armed = true
	select {
	case <-e.delivered:
	default:
	}
	e.mu.Unlock()
}

func (e *testEnd) waitDelivered(t *testing.T, closed <-chan error) {
	t.Helper()

	select {
	case <-e.delivered:
	case closeErr := <-closed:
		require.NoError(t, closeErr, "a full receive queue closed the connection")
		require.Fail(t, "a full receive queue closed the connection")
	case <-time.After(10 * time.Second):
		require.Fail(t, "timed out waiting for overflow datagram delivery")
	}
}

func (e *testEnd) deliver(datagram []byte) (int, error) {
	e.mu.Lock()
	handler := e.handler
	armed := e.armed
	e.mu.Unlock()
	if handler != nil {
		_ = handler(append([]byte(nil), datagram...))
	}
	if armed {
		select {
		case e.delivered <- struct{}{}:
		default:
		}
	}

	return len(datagram), nil
}

func newTestConn(local, remote *testEnd, onClose func(error)) *Conn {
	addr := func() net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

	return New(Config{
		WriteDatagram:      remote.deliver,
		SetDatagramHandler: local.setHandler,
		NetConn: netconn.Config{
			LocalAddr: addr, RemoteAddr: addr,
			SetWriteDeadline: func(time.Time) error { return nil },
		},
		OnClose: onClose,
	})
}

func startTestPair(t *testing.T, onServerClose func(*Conn, error)) (*Conn, *Conn, *testEnd) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	certificate, err := selfsign.GenerateSelfSigned()
	require.NoError(t, err)

	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	serverDTLS, err := dtls.DetachedServer(addr, dtls.WithCertificates(certificate),
		dtls.WithMaxVersion(protocol.Version1_2))
	require.NoError(t, err)
	clientDTLS, err := dtls.DetachedClient(addr, dtls.WithInsecureSkipVerify(true),
		dtls.WithMaxVersion(protocol.Version1_2))
	require.NoError(t, err)

	serverEnd := newTestEnd()
	clientEnd := newTestEnd()
	client := newTestConn(clientEnd, serverEnd, nil)
	var serverOnClose func(error)
	if onServerClose != nil {
		serverOnClose = func(closeErr error) {
			onServerClose(client, closeErr)
		}
	}
	server := newTestConn(serverEnd, clientEnd, serverOnClose)
	t.Cleanup(func() { _ = server.Close() })
	t.Cleanup(func() { _ = client.Close() })

	started := make(chan error, 1)
	go func() { started <- server.Start(ctx, serverDTLS) }()

	select {
	case <-serverEnd.ready:
	case <-ctx.Done():
		require.NoError(t, ctx.Err())
	}

	require.NoError(t, client.Start(ctx, clientDTLS))
	require.NoError(t, <-started)

	return server, client, serverEnd
}

// A full receive queue must drop the record, as a lossy datagram path would, and keep DTLS open.
func TestConnSurvivesFullReceiveQueue(t *testing.T) {
	serverClosed := make(chan error, 1)
	server, client, serverEnd := startTestPair(t, func(client *Conn, closeErr error) {
		select {
		case serverClosed <- closeErr:
		default:
		}
		_ = client.SetReadDeadline(time.Now())
	})

	filler := make([]byte, 1000)
	var err error
	for err == nil {
		err = server.Push(filler)
	}
	require.ErrorIs(t, err, packetio.ErrFull)

	require.NoError(t, client.SetReadDeadline(time.Now().Add(10*time.Second)))

	serverEnd.armDelivery()
	overflow := bytes.Repeat([]byte("x"), 1000)
	_, err = client.Write(overflow)
	require.NoError(t, err)
	serverEnd.waitDelivered(t, serverClosed)

	// Send a reverse-direction record through server.processEvents as an ordered barrier
	// proving the real event loop processed the overflow record without closing DTLS.
	barrier := []byte("barrier")
	_, err = server.Write(barrier)
	require.NoError(t, err, "a full receive queue closed the connection")

	buffer := make([]byte, 1500)
	n, err := client.Read(buffer)
	require.NoError(t, err, "a full receive queue closed the connection")
	require.Equal(t, barrier, buffer[:n])

	n, err = server.Read(buffer)
	require.NoError(t, err)
	require.Equal(t, filler, buffer[:n])

	_, err = client.Write([]byte("after"))
	require.NoError(t, err)
	require.NoError(t, server.SetReadDeadline(time.Now().Add(10*time.Second)))

	for {
		n, err = server.Read(buffer)
		require.NoError(t, err)
		if string(buffer[:n]) == "after" {
			break
		}
		require.Equal(t, filler, buffer[:n])
	}

	select {
	case closeErr := <-serverClosed:
		require.Failf(t, "a full receive queue closed the connection", "unexpected close error: %v", closeErr)
	default:
	}
}

// Non-ErrFull push errors must still propagate and close DTLS.
func TestConnClosesOnNonFullPushError(t *testing.T) {
	serverClosed := make(chan error, 1)
	server, client, _ := startTestPair(t, func(_ *Conn, closeErr error) {
		select {
		case serverClosed <- closeErr:
		default:
		}
	})

	require.NoError(t, server.Conn.Close())

	_, err := client.Write([]byte("trigger"))
	require.NoError(t, err)

	select {
	case closeErr := <-serverClosed:
		require.ErrorIs(t, closeErr, io.ErrClosedPipe)
	case <-time.After(10 * time.Second):
		require.Fail(t, "timed out waiting for connection to close on non-ErrFull push error")
	}
}
