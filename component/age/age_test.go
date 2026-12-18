package age

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDecryptBytes_PlaintextAndEncrypted(t *testing.T) {
	plain := bytes.Repeat([]byte("rules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n"), 4096)
	out, err := DecryptBytes(plain)
	require.NoError(t, err)
	require.Equal(t, plain, out)
	// Plaintext must return the original backing slice without copying.
	require.Equal(t, &plain[0], &out[0])

	// Verify encrypted age-armored round-trip still works identically.
	secKey, pubKey, err := GenX25519KeyPair()
	require.NoError(t, err)
	enc, err := EncryptBytes([]byte("hello-age-roundtrip"), pubKey)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(enc, fileHeaderBytes))

	dec, err := DecryptBytes(enc, secKey)
	require.NoError(t, err)
	require.Equal(t, []byte("hello-age-roundtrip"), dec)
}

func BenchmarkDecryptBytes_Plaintext2MiB(b *testing.B) {
	data := bytes.Repeat([]byte("  - DOMAIN-SUFFIX,example.org,DIRECT\n"), 60000) // ~2.2 MiB
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := DecryptBytes(data)
		if err != nil || len(out) != len(data) {
			b.Fatalf("unexpected result: len=%d err=%v", len(out), err)
		}
	}
}
