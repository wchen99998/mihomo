package log

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestIsDebugEnabled_LevelAndSubscribers(t *testing.T) {
	orig := Level()
	defer SetLevel(orig)

	SetLevel(INFO)
	require.False(t, IsDebugEnabled())

	SetLevel(DEBUG)
	require.True(t, IsDebugEnabled())

	SetLevel(INFO)
	require.False(t, IsDebugEnabled())

	sub := Subscribe()
	require.True(t, IsDebugEnabled())

	// Debugln MUST deliver debug events to subscribers even when console level is INFO.
	Debugln("subscriber-debug-event-%d", 42)
	select {
	case ev := <-sub:
		require.Equal(t, DEBUG, ev.LogLevel)
		require.Equal(t, "subscriber-debug-event-42", ev.Payload)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for debug event on subscriber while console level is INFO")
	}

	UnSubscribe(sub)
	require.False(t, IsDebugEnabled())
}

func TestEnabledAndSingLogger(t *testing.T) {
	orig := Level()
	defer SetLevel(orig)

	SetLevel(ERROR)
	require.False(t, Enabled(DEBUG))
	require.False(t, Enabled(INFO))
	require.False(t, Enabled(WARNING))
	require.True(t, Enabled(ERROR))

	// Filtered logs should not allocate when no subscriber is attached.
	allocs := testing.AllocsPerRun(50, func() {
		Infoln("filtered-info-%d", 123)
		Warnln("filtered-warn-%d", 456)
		Debugln("filtered-debug-%d", 789)
	})
	require.Equal(t, float64(0), allocs)

	// Calling singLogger methods directly when filtered must not run fmt.Sprint.
	var sl singLogger
	var sidl singInfoToDebugLogger
	singAllocs := testing.AllocsPerRun(50, func() {
		sl.Info("filtered-sing")
		sl.Debug("filtered-sing-debug")
		sidl.Info("filtered-sing-info-to-debug")
	})
	require.Equal(t, float64(0), singAllocs)

	// Subscriber receives literal "%" strings without format verb corruption.
	sub := Subscribe()
	defer UnSubscribe(sub)
	require.True(t, Enabled(INFO))

	SingLogger.Info("100% ok %s")
	select {
	case ev := <-sub:
		require.Equal(t, INFO, ev.LogLevel)
		require.Equal(t, "100% ok %s", ev.Payload)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SingLogger.Info event")
	}
}
