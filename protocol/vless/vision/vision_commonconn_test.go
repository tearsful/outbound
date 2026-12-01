package vision

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/tearsful/outbound/netproxy"
	"github.com/tearsful/outbound/protocol/vless/encryption"
)

type peelConn struct {
	netproxy.Conn
	inner netproxy.Conn
}

func (p *peelConn) IntrinsicConn() netproxy.Conn { return p.inner }

func TestVisionNewConnAcceptsCommonConnOverTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	certPEM, keyPEM := mustTestCert(t)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		sc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
		_ = sc.Handshake()
		// keep open briefly for client NewConn
		time.Sleep(200 * time.Millisecond)
		_ = sc.Close()
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", MinVersion: tls.VersionTLS13})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}

	// *tls.Conn satisfies netproxy.Conn; wrap with FakeNetConn like REALITY does.
	under := &netproxy.FakeNetConn{Conn: tc}
	cc := encryption.NewCommonConn(under, true)
	// Simulate VLESS Conn IntrinsicConn peel: overlay -> CommonConn -> TLS
	overlay := &peelConn{Conn: cc, inner: cc}

	vc, err := NewConn(overlay, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn with CommonConn: %v", err)
	}
	if !vc.disableTCPSplice {
		t.Fatal("expected disableTCPSplice when CommonConn sits on TLS")
	}
	if vc.disableDirect {
		t.Fatal("Direct onto TLS/REALITY should remain allowed (Xray UnwrapRawConn)")
	}
	if vc.input == nil || vc.rawInput == nil {
		t.Fatal("expected CommonConn input/rawInput wired")
	}
	if _, ok := vc.tlsConn.(*tls.Conn); !ok {
		t.Fatalf("tlsConn=%T, want *tls.Conn for version check", vc.tlsConn)
	}
	if _, ok := vc.Conn.(*tls.Conn); !ok {
		t.Fatalf("Conn=%T, want *tls.Conn for Direct I/O (not raw TCP)", vc.Conn)
	}
}

func TestVisionNewConnRejectsCommonConnOverPlainTCP(t *testing.T) {
	// Xray requires TLS/REALITY under Vision; RAW TCP under CommonConn is rejected.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	cc := encryption.NewCommonConn(&netproxy.FakeNetConn{Conn: a}, true)
	_, err := NewConn(cc, make([]byte, 16))
	if err == nil {
		t.Fatal("expected error for CommonConn without TLS/REALITY underlay")
	}
}

func mustTestCert(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}
