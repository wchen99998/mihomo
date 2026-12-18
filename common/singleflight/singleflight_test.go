package singleflight

import (
	"sync"
	"testing"
)

func TestGroupStoreResultConcurrentDoRace(t *testing.T) {
	var g Group[int]
	g.StoreResult = true

	for iter := 0; iter < 50; iter++ {
		g.Reset()
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v, err, _ := g.Do("k", func() (int, error) {
					return 42, nil
				})
				if err != nil || v != 42 {
					t.Errorf("unexpected result: v=%d err=%v", v, err)
				}
			}()
		}
		wg.Wait()
	}
}
