// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package detacheddtls

import (
	"context"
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
	delivered chan struct{}
}

func (e *testEnd) setHandler(handler func([]byte) error) func() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.handler = handler

	return func() {}
}

func (e *testEnd) deliver(datagram []byte) (int, error) {
	e.mu.Lock()
	handler := e.handler
	e.mu.Unlock()
	if handler != nil {
		_ = handler(append([]byte(nil), datagram...))
	}
	select {
	case e.delivered <- struct{}{}:
	default:
	}

	return len(datagram), nil
}

func newTestConn(local, remote *testEnd) *Conn {
	addr := func() net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

	return New(Config{
		WriteDatagram:      remote.deliver,
		SetDatagramHandler: local.setHandler,
		NetConn: netconn.Config{
			LocalAddr: addr, RemoteAddr: addr,
			SetWriteDeadline: func(time.Time) error { return nil },
		},
	})
}

// A full receive queue must drop the record, as a lossy datagram path would, and keep DTLS open.
func TestConnSurvivesFullReceiveQueue(t *testing.T) {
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

	serverEnd := &testEnd{delivered: make(chan struct{}, 1)}
	clientEnd := &testEnd{delivered: make(chan struct{}, 1)}
	server, client := newTestConn(serverEnd, clientEnd), newTestConn(clientEnd, serverEnd)
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()
	started := make(chan error, 1)
	go func() { started <- server.Start(ctx, serverDTLS) }()
	require.NoError(t, client.Start(ctx, clientDTLS))
	require.NoError(t, <-started)
	select {
	case <-serverEnd.delivered:
	default:
	}

	filler := make([]byte, 1000)
	for err = nil; err == nil; {
		err = server.Push(filler)
	}
	require.ErrorIs(t, err, packetio.ErrFull)

	_, err = client.Write(filler)
	require.NoError(t, err)
	<-serverEnd.delivered
	server.eventMu.Lock()
	if !server.closed {
		err = server.processReadyEvents(server.dtlsConn)
	}
	closed := server.closed
	server.eventMu.Unlock()
	require.NoError(t, err)
	require.False(t, closed, "a full receive queue closed the connection")

	buffer := make([]byte, 1500)
	_, err = server.Read(buffer)
	require.NoError(t, err)
	_, err = client.Write([]byte("after"))
	require.NoError(t, err)
	require.NoError(t, server.SetReadDeadline(time.Now().Add(10*time.Second)))
	for {
		n, err := server.Read(buffer)
		require.NoError(t, err)
		if string(buffer[:n]) == "after" {
			return
		}
	}
}
