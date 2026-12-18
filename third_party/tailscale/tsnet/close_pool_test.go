package tsnet

import (
	"reflect"
	"testing"
)

func TestCloseOnErrorPoolLIFO(t *testing.T) {
	var order []int
	var pool closeOnErrorPool
	pool.addFunc(func() { order = append(order, 1) })
	pool.addFunc(func() { order = append(order, 2) })
	pool.addFunc(func() { order = append(order, 3) })

	// Verify pointer receiver works via defer pool.closeAllIfError(&retErr)
	var retErr error
	func() {
		defer pool.closeAllIfError(&retErr)
		pool.addFunc(func() { order = append(order, 4) })
		retErr = errTestSentinel
	}()

	want := []int{4, 3, 2, 1}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("close order = %v; want %v", order, want)
	}
}

type testErr string

func (e testErr) Error() string { return string(e) }

const errTestSentinel = testErr("boom")
