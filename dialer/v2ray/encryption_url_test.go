package v2ray

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestParseVlessURLKeepsEncryptionKeys(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	enc := "mlkem768x25519plus.native.0rtt." + b64
	link := "vless://12203a60-7e88-4930-b778-a9fa80c911e5@127.0.0.1:443?type=tcp&encryption=" + enc + "&security=none#pq"
	data, err := ParseVlessURL(link)
	if err != nil {
		t.Fatal(err)
	}
	if data.Encryption != enc {
		t.Fatalf("encryption stripped: %q", data.Encryption)
	}
}
