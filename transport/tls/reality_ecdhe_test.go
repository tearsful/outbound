package tls

import (
	"strings"
	"encoding/base64"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"net"
	"testing"

	utls "github.com/refraction-networking/utls"
)

func mustGenerateX25519Key(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate x25519 key: %v", err)
	}
	return key
}

func TestRealityECDHEKeyPrefersKeyShareKeysEcdhe(t *testing.T) {
	key := mustGenerateX25519Key(t)
	state := &utls.PubClientHandshakeState{
		State13: utls.TLS13OnlyState{
			KeyShareKeys: &utls.KeySharePrivateKeys{
				Ecdhe: key,
			},
		},
	}
	if got := realityECDHEKey(state); got != key {
		t.Fatalf("expected key from KeyShareKeys.Ecdhe")
	}
}

func TestRealityECDHEKeyFallsBackToMlkemEcdhe(t *testing.T) {
	key := mustGenerateX25519Key(t)
	state := &utls.PubClientHandshakeState{
		State13: utls.TLS13OnlyState{
			KeyShareKeys: &utls.KeySharePrivateKeys{
				MlkemEcdhe: key,
			},
		},
	}
	if got := realityECDHEKey(state); got != key {
		t.Fatalf("expected key from KeyShareKeys.MlkemEcdhe")
	}
}

func TestRealityECDHEKeyFallsBackToDeprecatedField(t *testing.T) {
	key := mustGenerateX25519Key(t)
	state := &utls.PubClientHandshakeState{
		State13: utls.TLS13OnlyState{
			EcdheKey: key,
		},
	}
	if got := realityECDHEKey(state); got != key {
		t.Fatalf("expected key from deprecated EcdheKey field")
	}
}

func TestDropHybridKeyShareLeavesClassicX25519(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	uConn := utls.UClient(client, &utls.Config{InsecureSkipVerify: true, ServerName: "example.com"}, utls.HelloChrome_Auto)
	if err := uConn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	dropHybridKeyShare(uConn)
	if key := realityECDHEKey(&uConn.HandshakeState); key == nil {
		t.Fatal("expected usable ECDHE key after dropping MLKEM share")
	}
	for _, ext := range uConn.Extensions {
		switch e := ext.(type) {
		case *utls.KeyShareExtension:
			for _, share := range e.KeyShares {
				if share.Group == utls.X25519MLKEM768 {
					t.Fatal("X25519MLKEM768 key share still present after drop")
				}
			}
		case *utls.SupportedCurvesExtension:
			for _, curve := range e.Curves {
				if curve == utls.X25519MLKEM768 {
					t.Fatal("X25519MLKEM768 curve still present after drop")
				}
			}
		}
	}
}

func TestRealitySealAuthUsesAESGCMRegardlessOfCipherSuites(t *testing.T) {
	authKey := make([]byte, 32)
	for i := range authKey {
		authKey[i] = byte(i + 1)
	}
	hello := &utls.PubClientHelloMsg{
		Raw:          make([]byte, 128),
		Random:       make([]byte, 32),
		SessionId:    make([]byte, 32),
		CipherSuites: []uint16{utls.TLS_CHACHA20_POLY1305_SHA256, utls.TLS_AES_128_GCM_SHA256},
	}
	for i := range hello.Random {
		hello.Random[i] = byte(0x40 + i)
	}
	hello.SessionId[0], hello.SessionId[1], hello.SessionId[2] = 1, 8, 10
	binary.BigEndian.PutUint32(hello.SessionId[4:], 0x11223344)
	copy(hello.SessionId[8:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	wantPayload := append([]byte(nil), hello.SessionId[:16]...)

	if err := realitySealAuth(hello, authKey); err != nil {
		t.Fatalf("seal REALITY auth: %v", err)
	}
	if !bytes.Equal(hello.Raw[39:71], hello.SessionId) {
		t.Fatal("sealed session ID was not copied into the raw ClientHello")
	}

	ciphertext := append([]byte(nil), hello.Raw[39:71]...)
	clear(hello.Raw[39:71])
	block, err := aes.NewCipher(authKey)
	if err != nil {
		t.Fatalf("build AES block: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("build AES-GCM: %v", err)
	}
	got, err := aead.Open(nil, hello.Random[20:], ciphertext, hello.Raw)
	if err != nil {
		t.Fatalf("server could not open REALITY auth payload with AES-GCM: %v", err)
	}
	if !bytes.Equal(got, wantPayload) {
		t.Fatalf("auth payload mismatch: got %x want %x", got, wantPayload)
	}
}

func TestNewRealityStripsSpiderScheduleFromSpiderX(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pbk := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	link := "reality://example.com:443?pbk=" + pbk + "&sid=0102030405060708&fp=chrome&spx=%2Fpath%3Fp%3D1-2%26c%3D3"
	r, err := NewReality(link, nil)
	if err != nil {
		t.Fatalf("NewReality: %v", err)
	}
	if strings.Contains(r.spiderX, "p=") || strings.Contains(r.spiderX, "c=") {
		t.Fatalf("spider schedule leaked into spiderX: %q", r.spiderX)
	}
	if !strings.HasPrefix(r.spiderX, "/path") {
		t.Fatalf("unexpected spiderX %q", r.spiderX)
	}
	if r.spiderY[0] != 1 || r.spiderY[1] != 2 || r.spiderY[2] != 3 || r.spiderY[3] != 3 {
		t.Fatalf("unexpected spiderY %#v", r.spiderY)
	}
	if !r.pqHybrid.Load() {
		t.Fatal("expected default REALITY hello to keep the fingerprint hybrid share")
	}
	if r.clientVer != [3]byte{Reality_Version_x, Reality_Version_y, Reality_Version_z} {
		t.Fatalf("default clientVer=%v", r.clientVer)
	}
}


func TestRealityClientVersionDefaultIsModernXrayMarker(t *testing.T) {
	// Default only; links may override with ver=/xver=.
	if Reality_Version_x != 25 || Reality_Version_y != 10 || Reality_Version_z != 15 {
		t.Fatalf("default Reality_Version=%d.%d.%d, want 25.10.15", Reality_Version_x, Reality_Version_y, Reality_Version_z)
	}
}

func TestNewRealityHonorsVerQuery(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pbk := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	link := "reality://example.com:443?pbk=" + pbk + "&sid=0102030405060708&fp=chrome&ver=1.2.3"
	r, err := NewReality(link, nil)
	if err != nil {
		t.Fatalf("NewReality: %v", err)
	}
	if r.clientVer != [3]byte{1, 2, 3} {
		t.Fatalf("clientVer=%v want 1.2.3", r.clientVer)
	}
}
