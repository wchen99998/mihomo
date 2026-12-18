//go:build ios && ios_ne

package cachefile

import (
	"errors"
	"net/netip"
	"time"

	"github.com/metacubex/mihomo/common/utils"
)

// CacheFile is a lock-free no-op stub under ios && ios_ne so the iOS
// NetworkExtension never links bbolt or acquires flock() (preventing 0xdead10cc
// crashes and flash fsync battery drain).
type CacheFile struct{}

type FakeIpStore struct{}

type EtagWithHash struct {
	Hash utils.HashType
	ETag string
	Time time.Time
}

type StorageData struct {
	Data []byte
	Time time.Time
}

var defaultCache = &CacheFile{}

func Cache() *CacheFile {
	return defaultCache
}

func (c *CacheFile) SetSelected(group, selected string)        {}
func (c *CacheFile) SelectedMap() map[string]string            { return nil }
func (c *CacheFile) Close() error                              { return nil }
func (c *CacheFile) FakeIpStore() *FakeIpStore                 { return &FakeIpStore{} }
func (c *CacheFile) FakeIpStore6() *FakeIpStore                { return &FakeIpStore{} }
func (c *CacheFile) SetETagWithHash(string, EtagWithHash)      {}
func (c *CacheFile) GetETagWithHash(string) EtagWithHash       { return EtagWithHash{} }
func (c *CacheFile) GetStorage(string) []byte                  { return nil }
func (c *CacheFile) SetStorage(string, []byte)                 {}
func (c *CacheFile) DeleteStorage(string)                      {}
func (c *CacheFile) SetSubscriptionInfo(string, string)        {}
func (c *CacheFile) GetSubscriptionInfo(string) string         { return "" }

func (f *FakeIpStore) GetByHost(string) (netip.Addr, bool)       { return netip.Addr{}, false }
func (f *FakeIpStore) PutByHost(string, netip.Addr)              {}
func (f *FakeIpStore) GetByIP(netip.Addr) (string, bool)         { return "", false }
func (f *FakeIpStore) PutByIP(netip.Addr, string)                {}
func (f *FakeIpStore) PutMapping(netip.Addr, string, bool) error { return errors.New("cachefile disabled on ios_ne") }
func (f *FakeIpStore) DelByIP(netip.Addr)                        {}
func (f *FakeIpStore) FlushFakeIP() error                        { return nil }
