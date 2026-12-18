//go:build !(ios && ios_ne)

package cachefile

import (
	"bytes"
	"errors"
	"net/netip"

	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/bbolt"
)

type FakeIpStore struct {
	*CacheFile
	bucketName []byte
}

func (c *CacheFile) FakeIpStore() *FakeIpStore {
	return &FakeIpStore{c, bucketFakeip}
}

func (c *CacheFile) FakeIpStore6() *FakeIpStore {
	return &FakeIpStore{c, bucketFakeip6}
}

func (c *FakeIpStore) GetByHost(host string) (ip netip.Addr, exist bool) {
	if c.DB == nil {
		return
	}
	c.DB.View(func(t *bbolt.Tx) error {
		if bucket := t.Bucket(c.bucketName); bucket != nil {
			if v := bucket.Get([]byte(host)); v != nil {
				ip, exist = netip.AddrFromSlice(v)
			}
		}
		return nil
	})
	return
}

func (c *FakeIpStore) PutByHost(host string, ip netip.Addr) {
	if c.DB == nil {
		return
	}
	err := c.DB.Update(func(t *bbolt.Tx) error {
		bucket, err := t.CreateBucketIfNotExists(c.bucketName)
		if err != nil {
			return err
		}
		return bucket.Put([]byte(host), ip.AsSlice())
	})
	if err != nil {
		log.Warnln("[CacheFile] write cache to %s failed: %s", c.DB.Path(), err.Error())
	}
}

func (c *FakeIpStore) GetByIP(ip netip.Addr) (host string, exist bool) {
	if c.DB == nil {
		return
	}
	c.DB.View(func(t *bbolt.Tx) error {
		if bucket := t.Bucket(c.bucketName); bucket != nil {
			if v := bucket.Get(ip.AsSlice()); v != nil {
				host, exist = string(v), true
			}
		}
		return nil
	})
	return
}

func (c *FakeIpStore) PutByIP(ip netip.Addr, host string) {
	if c.DB == nil {
		return
	}
	err := c.DB.Update(func(t *bbolt.Tx) error {
		bucket, err := t.CreateBucketIfNotExists(c.bucketName)
		if err != nil {
			return err
		}
		return bucket.Put(ip.AsSlice(), []byte(host))
	})
	if err != nil {
		log.Warnln("[CacheFile] write cache to %s failed: %s", c.DB.Path(), err.Error())
	}
}

// PutMapping atomically cleans up any previous mapping owned by ip (when delOld is true)
// or stale reverse mapping for host, and writes ip->host and host->ip in a single
// bbolt Update transaction.
func (c *FakeIpStore) PutMapping(ip netip.Addr, host string, delOld bool) error {
	if c.DB == nil {
		return errors.New("cachefile db is nil")
	}
	if host == "" {
		return errors.New("fakeip host is empty")
	}
	addr := ip.AsSlice()
	hostBytes := []byte(host)
	err := c.DB.Update(func(t *bbolt.Tx) error {
		bucket, err := t.CreateBucketIfNotExists(c.bucketName)
		if err != nil {
			return err
		}
		if delOld {
			if oldHost := bucket.Get(addr); len(oldHost) > 0 {
				var keyBuf [256]byte
				var keyCopy []byte
				if len(oldHost) <= len(keyBuf) {
					keyCopy = keyBuf[:copy(keyBuf[:], oldHost)]
				} else {
					keyCopy = append([]byte(nil), oldHost...)
				}
				// Only delete oldHost's forward entry if it still points to addr.
				if bytes.Equal(bucket.Get(keyCopy), addr) {
					if err := bucket.Delete(keyCopy); err != nil {
						return err
					}
				}
			}
		}
		// If host previously mapped to a different IP, clean up that stale reverse entry.
		if prevIP := bucket.Get(hostBytes); len(prevIP) > 0 && !bytes.Equal(prevIP, addr) {
			var ipBuf [16]byte
			var ipCopy []byte
			if len(prevIP) <= len(ipBuf) {
				ipCopy = ipBuf[:copy(ipBuf[:], prevIP)]
			} else {
				ipCopy = append([]byte(nil), prevIP...)
			}
			if bytes.Equal(bucket.Get(ipCopy), hostBytes) {
				if err := bucket.Delete(ipCopy); err != nil {
					return err
				}
			}
		}
		if err := bucket.Put(addr, hostBytes); err != nil {
			return err
		}
		return bucket.Put(hostBytes, addr)
	})
	if err != nil {
		log.Warnln("[CacheFile] write cache to %s failed: %s", c.DB.Path(), err.Error())
	}
	return err
}

func (c *FakeIpStore) DelByIP(ip netip.Addr) {
	if c.DB == nil {
		return
	}

	addr := ip.AsSlice()
	err := c.DB.Update(func(t *bbolt.Tx) error {
		bucket, err := t.CreateBucketIfNotExists(c.bucketName)
		if err != nil {
			return err
		}
		host := bucket.Get(addr)
		err = bucket.Delete(addr)
		if len(host) > 0 {
			if err = bucket.Delete(host); err != nil {
				return err
			}
		}
		return err
	})
	if err != nil {
		log.Warnln("[CacheFile] write cache to %s failed: %s", c.DB.Path(), err.Error())
	}
}

func (c *FakeIpStore) FlushFakeIP() error {
	if c.DB == nil {
		return nil
	}
	err := c.DB.Update(func(t *bbolt.Tx) error {
		bucket := t.Bucket(c.bucketName)
		if bucket == nil {
			return nil
		}
		return t.DeleteBucket(c.bucketName)
	})
	return err
}
