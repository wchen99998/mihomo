package tuic

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"

	list "github.com/bahlo/generic-list-go"
)

type PoolClient struct {
	newClientOptionV4 *ClientOptionV4
	newClientOptionV5 *ClientOptionV5

	dialFn          DialFunc
	tcpClients      list.List[Client]
	tcpClientsMutex sync.Mutex
	udpClients      list.List[Client]
	udpClientsMutex sync.Mutex
	closed          atomic.Bool
}

func (t *PoolClient) Close() error {
	if !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	var toClose []Client
	t.tcpClientsMutex.Lock()
	for it := t.tcpClients.Front(); it != nil; {
		next := it.Next()
		if it.Value != nil {
			toClose = append(toClose, it.Value)
		}
		t.tcpClients.Remove(it)
		it = next
	}
	t.tcpClientsMutex.Unlock()

	t.udpClientsMutex.Lock()
	for it := t.udpClients.Front(); it != nil; {
		next := it.Next()
		if it.Value != nil {
			toClose = append(toClose, it.Value)
		}
		t.udpClients.Remove(it)
		it = next
	}
	t.udpClientsMutex.Unlock()

	for _, client := range toClose {
		client.Close()
	}
	return nil
}

func (t *PoolClient) DialContext(ctx context.Context, metadata *C.Metadata) (net.Conn, error) {
	if t.closed.Load() {
		return nil, net.ErrClosed
	}
	client := t.getClient(false)
	if client == nil {
		return nil, net.ErrClosed
	}
	conn, err := client.DialContext(ctx, metadata)
	if errors.Is(err, TooManyOpenStreams) {
		client = t.newClient(false)
		if client == nil {
			return nil, net.ErrClosed
		}
		conn, err = client.DialContext(ctx, metadata)
	}
	if err != nil {
		return nil, err
	}
	return N.NewRefConn(conn, t), err
}

func (t *PoolClient) ListenPacket(ctx context.Context, metadata *C.Metadata) (net.PacketConn, error) {
	if t.closed.Load() {
		return nil, net.ErrClosed
	}
	client := t.getClient(true)
	if client == nil {
		return nil, net.ErrClosed
	}
	pc, err := client.ListenPacket(ctx, metadata)
	if errors.Is(err, TooManyOpenStreams) {
		client = t.newClient(true)
		if client == nil {
			return nil, net.ErrClosed
		}
		pc, err = client.ListenPacket(ctx, metadata)
	}
	if err != nil {
		return nil, err
	}
	return N.NewRefPacketConn(pc, t), nil
}

func (t *PoolClient) newClient(udp bool) (client Client) {
	clients := &t.tcpClients
	clientsMutex := &t.tcpClientsMutex
	if udp {
		clients = &t.udpClients
		clientsMutex = &t.udpClientsMutex
	}

	clientsMutex.Lock()
	defer clientsMutex.Unlock()

	if t.closed.Load() {
		return nil
	}

	if t.newClientOptionV4 != nil {
		client = NewClientV4(t.newClientOptionV4, udp, t.dialFn)
	} else {
		client = NewClientV5(t.newClientOptionV5, udp, t.dialFn)
	}

	client.SetLastVisited(time.Now())

	clients.PushFront(client)
	return client
}

func (t *PoolClient) getClient(udp bool) Client {
	clients := &t.tcpClients
	clientsMutex := &t.tcpClientsMutex
	if udp {
		clients = &t.udpClients
		clientsMutex = &t.udpClientsMutex
	}
	var bestClient Client
	var expired []Client
	now := time.Now()

	clientsMutex.Lock()
	if t.closed.Load() {
		clientsMutex.Unlock()
		return nil
	}
	for it := clients.Front(); it != nil; {
		client := it.Value
		if client == nil {
			next := it.Next()
			clients.Remove(it)
			it = next
			continue
		}
		if bestClient == nil {
			bestClient = client
		} else if client.OpenStreams() < bestClient.OpenStreams() {
			bestClient = client
		}
		it = it.Next()
	}
	for it := clients.Front(); it != nil; {
		client := it.Value
		if client != bestClient && client.OpenStreams() == 0 && now.Sub(client.LastVisited()) > 30*time.Minute {
			expired = append(expired, client)
			next := it.Next()
			clients.Remove(it)
			it = next
			continue
		}
		it = it.Next()
	}
	if bestClient != nil {
		bestClient.SetLastVisited(now)
	}
	clientsMutex.Unlock()

	for _, client := range expired {
		client.Close()
	}

	if bestClient == nil {
		return t.newClient(udp)
	}
	return bestClient
}

func NewPoolClientV4(clientOption *ClientOptionV4, dialFn DialFunc) *PoolClient {
	p := &PoolClient{
		dialFn: dialFn,
	}
	newClientOption := *clientOption
	p.newClientOptionV4 = &newClientOption
	return p
}

func NewPoolClientV5(clientOption *ClientOptionV5, dialFn DialFunc) *PoolClient {
	p := &PoolClient{
		dialFn: dialFn,
	}
	newClientOption := *clientOption
	p.newClientOptionV5 = &newClientOption
	return p
}
