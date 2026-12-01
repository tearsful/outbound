package encryption

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestParseClientEncryptionWithX25519Key(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	raw := "mlkem768x25519plus.native.0rtt." + b64
	cfg, err := ParseClientEncryption(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Enabled || cfg.Seconds != 1 || cfg.XorMode != 0 {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	if len(cfg.NfsPKeys) != 1 || len(cfg.NfsPKeys[0]) != 32 {
		t.Fatalf("unexpected keys: %d", len(cfg.NfsPKeys))
	}
}

func TestClientInstanceInitMLKEM(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	pub := dk.EncapsulationKey().Bytes()
	if len(pub) != 1184 {
		t.Fatalf("unexpected pub len %d", len(pub))
	}
	c := &ClientInstance{}
	if err := c.Init([][]byte{pub}, 0, 1, ""); err != nil {
		t.Fatal(err)
	}
	if c.RelaysLength != 1088 {
		t.Fatalf("relays length=%d want 1088", c.RelaysLength)
	}
}

func TestNewPostQuantumEncryptionRequiresKeys(t *testing.T) {
	_, err := NewPostQuantumEncryption("mlkem768x25519plus.native.0rtt", nil, "")
	if err == nil {
		t.Fatal("expected missing keys error")
	}
}
