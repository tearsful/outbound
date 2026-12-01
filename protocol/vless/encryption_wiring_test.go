package vless

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/tearsful/outbound/protocol"
)

func TestDialerWiresFullEncryptionKeys(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	enc := "mlkem768x25519plus.native.0rtt.100-35-35.100-0-0." + b64

	d, err := NewDialer(nil, protocol.Header{
		ProxyAddress: "127.0.0.1:443",
		Password:     "12203a60-7e88-4930-b778-a9fa80c911e5",
		IsClient:     true,
		Feature1:     "",
		Feature2:     enc,
		Feature3:     "tcp",
		Extra: map[string]string{
			"encryption_remnant": "100-35-35.100-0-0." + b64,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	vd := d.(*Dialer)
	if vd.encryption != enc {
		t.Fatalf("dialer encryption=%q", vd.encryption)
	}
	if vd.pqeEncryption == nil {
		t.Fatal("expected PQE initialized")
	}
	if len(vd.nfsKeys) != 1 || len(vd.nfsKeys[0]) != 32 {
		t.Fatalf("nfsKeys=%d len0=%d", len(vd.nfsKeys), len(vd.nfsKeys[0]))
	}
}

func TestDialerDefersPQEWithoutKeys(t *testing.T) {
	d, err := NewDialer(nil, protocol.Header{
		ProxyAddress: "127.0.0.1:443",
		Password:     "12203a60-7e88-4930-b778-a9fa80c911e5",
		IsClient:     true,
		Feature1:     "",
		Feature2:     "mlkem768x25519plus.native.0rtt",
		Feature3:     "tcp",
	})
	if err != nil {
		t.Fatal(err)
	}
	vd := d.(*Dialer)
	if vd.pqeEncryption != nil {
		t.Fatal("PQE should be deferred when keys are missing")
	}
	if err := vd.ensurePQE(nil); err == nil {
		t.Fatal("ensurePQE should fail without keys")
	}
}

func TestEnsurePQEParsesKeysFromEncryptionString(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	enc := "mlkem768x25519plus.native.0rtt." + b64
	d, err := NewDialer(nil, protocol.Header{
		ProxyAddress: "127.0.0.1:443",
		Password:     "12203a60-7e88-4930-b778-a9fa80c911e5",
		IsClient:     true,
		Feature1:     "",
		Feature2:     enc,
		Feature3:     "tcp",
	})
	if err != nil {
		t.Fatal(err)
	}
	vd := d.(*Dialer)
	vd.pqeMu.Lock()
	vd.pqeEncryption = nil
	vd.nfsKeys = nil
	vd.pqeMu.Unlock()
	if err := vd.ensurePQE(nil); err != nil {
		t.Fatalf("ensurePQE should parse embedded keys: %v", err)
	}
	if vd.pqeEncryption == nil {
		t.Fatal("pqe still nil")
	}
}
