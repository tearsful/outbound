package v2ray

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/tearsful/outbound/protocol/direct"
	"github.com/tearsful/outbound/protocol/vless"
)

func TestNewV2RayFromLinkWiresPQE(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	enc := "mlkem768x25519plus.xorpub.0rtt.100-35-35.100-0-0." + b64
	link := "vless://12203a60-7e88-4930-b778-a9fa80c911e5@127.0.0.1:8443?type=tcp&security=none&encryption=" + enc + "#pq"

	d, prop, err := NewV2Ray(nil, direct.SymmetricDirect, link)
	if err != nil {
		t.Fatalf("NewV2Ray: %v", err)
	}
	if prop == nil || prop.Protocol != "vless" {
		t.Fatalf("property=%+v", prop)
	}
	vd, ok := d.(*vless.Dialer)
	if !ok {
		t.Fatalf("dialer type %T, want *vless.Dialer", d)
	}
	if vd.EncryptionParam() != enc {
		t.Fatalf("encryption=%q", vd.EncryptionParam())
	}
	if !vd.PQEncryptionEnabled() {
		t.Fatal("expected PQ encryption enabled from link")
	}
}

func TestParseAndExportEncryptionRoundTrip(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	enc := "mlkem768x25519plus.native.0rtt." + b64
	in := "vless://12203a60-7e88-4930-b778-a9fa80c911e5@10.0.0.1:443?type=tcp&encryption=" + enc + "&security=none#n"
	s, err := ParseVlessURL(in)
	if err != nil {
		t.Fatal(err)
	}
	if s.Encryption != enc {
		t.Fatalf("parse encryption=%q", s.Encryption)
	}
	out := s.ExportToURL()
	s2, err := ParseVlessURL(out)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Encryption != enc {
		t.Fatalf("export/parse encryption=%q from %q", s2.Encryption, out)
	}
}
