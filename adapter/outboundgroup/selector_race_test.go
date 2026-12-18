package outboundgroup

import (
	"sync"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

func TestSelectorConcurrentSelectRace(t *testing.T) {
	p1 := adapter.NewProxy(outbound.NewDirect())
	p2 := adapter.NewProxy(outbound.NewReject())
	pd, err := provider.NewCompatibleProvider("test", []C.Proxy{p1, p2}, provider.NewHealthCheck(nil, "", 0, 0, true, nil))
	if err != nil {
		t.Fatal(err)
	}

	sel, err := NewSelector(
		GroupCommonOption{Name: "PROXY"},
		SelectorOption{DefaultSelected: "DIRECT"},
		p1,
		[]P.ProxyProvider{pd},
	)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				if (id+j)%2 == 0 {
					_ = sel.Set("DIRECT")
				} else {
					_ = sel.Set("REJECT")
				}
				_ = sel.Now()
				_ = sel.selectedProxy(false)
			}
		}(i)
	}
	wg.Wait()
}
