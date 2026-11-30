package identity

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

// BenchmarkVerify measures checking one request signature, the first thing
// the gateway does with every call. The body is a typical 1 KiB request.
func BenchmarkVerify(b *testing.B) {
	seed := make([]byte, ed25519.SeedSize)
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	body := []byte(`{"arguments":{"text":"` + strings.Repeat("a", 1000) + `"}}`)
	now := time.Unix(1_700_000_000, 0)
	signature, err := Sign(private, now.Unix(), "bench-nonce-000000000001", body)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := Verify(public, now.Unix(), "bench-nonce-000000000001", body, signature, now); err != nil {
			b.Fatal(err)
		}
	}
}
