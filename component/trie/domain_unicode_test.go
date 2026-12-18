package trie_test

import (
	"testing"

	"github.com/metacubex/mihomo/component/trie"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDomainSetAndMapUnicodeLowerOrder(t *testing.T) {
	// Combining sequence where lowercasing before reversing produces a different
	// rune order than reversing before lowercasing if multi-rune lowercase occurs,
	// plus non-ASCII uppercase characters like Turkish İ (U+0130) and German ẞ (U+1E9E).
	var sb trie.DomainSetBuilder
	require.NoError(t, sb.Insert("+.İ.example.com"))
	require.NoError(t, sb.Insert("+.ÄÖÜ.example.com"))
	set := sb.Build()

	assert.True(t, set.Has("İ.example.com"))
	assert.True(t, set.Has("i.example.com"))
	assert.True(t, set.Has("SUB.İ.EXAMPLE.COM"))
	assert.True(t, set.Has("äöü.example.com"))
	assert.True(t, set.Has("SUB.ÄÖÜ.EXAMPLE.COM"))

	var mb trie.DomainMapBuilder[int]
	require.NoError(t, mb.Insert("+.İ.example.com", 1))
	require.NoError(t, mb.Insert("+.ÄÖÜ.example.com", 2))
	dm := mb.Build()

	v, ok := dm.Lookup("SUB.İ.EXAMPLE.COM")
	assert.True(t, ok)
	assert.Equal(t, 1, v)
	v, ok = dm.Lookup("SUB.ÄÖÜ.EXAMPLE.COM")
	assert.True(t, ok)
	assert.Equal(t, 2, v)
}
