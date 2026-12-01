package tls

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/tearsful/outbound/protocol/direct"
)

func TestNewRealityParsesPqv(t *testing.T) {
	pub, _, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if len(pubBytes) != 1952 {
		t.Fatalf("pub len=%d", len(pubBytes))
	}
	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{
		"sni": []string{"example.com"},
		"fp":  []string{"chrome"},
		"sid": []string{"1f0b9d"},
		"pbk": []string{base64.RawURLEncoding.EncodeToString(x25519.PublicKey().Bytes())},
		"pqv": []string{base64.RawURLEncoding.EncodeToString(pubBytes)},
	}
	r, err := NewReality("reality://example.com:443?"+q.Encode(), direct.SymmetricDirect)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.mldsa65Verify) != 1952 {
		t.Fatalf("mldsa65Verify len=%d", len(r.mldsa65Verify))
	}
}

func TestNewRealityRejectsBadPqvLength(t *testing.T) {
	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{
		"sni": []string{"example.com"},
		"fp":  []string{"chrome"},
		"sid": []string{"1f0b9d"},
		"pbk": []string{base64.RawURLEncoding.EncodeToString(x25519.PublicKey().Bytes())},
		"pqv": []string{base64.RawURLEncoding.EncodeToString([]byte("short"))},
	}
	_, err = NewReality("reality://example.com:443?"+q.Encode(), direct.SymmetricDirect)
	if err == nil || !strings.Contains(err.Error(), "pqv length") {
		t.Fatalf("expected pqv length error, got %v", err)
	}
}
