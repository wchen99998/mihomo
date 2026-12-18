package observable

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestObservableHasSubscribersClearedOnClose(t *testing.T) {
	ch := make(chan int, 1)
	obs := NewObservable[int](ch)
	require.False(t, obs.HasSubscribers())

	sub, err := obs.Subscribe()
	require.NoError(t, err)
	require.NotNil(t, sub)
	require.True(t, obs.HasSubscribers())

	// Closing iterable closes observable and must zero subscriber count even
	// if subscribers never called UnSubscribe.
	close(ch)
	require.Eventually(t, func() bool {
		return !obs.HasSubscribers()
	}, 2*time.Second, 10*time.Millisecond)
}
