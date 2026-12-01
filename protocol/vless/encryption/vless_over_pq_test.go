package encryption

import (
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

// Ensures application data (VLESS-like header bytes) survives PQ AEAD framing
// after handshake — mirrors dialer order: Handshake → Write(request).
func TestVLESSHeaderOverPQCommonConn(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server := &ServerInstance{}
	if err := server.Init([][]byte{priv.Bytes()}, 0, 1, 0, deterministicPadding); err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	const vlessHeader = "\x00" + // version
		"\x12\x20\x3a\x60\x7e\x88\x49\x30\xb7\x78\xa9\xfa\x80\xc9\x11\xe5" + // uuid
		"\x00" + // addons len
		"\x01" + // cmd tcp
		"\x01\xbb" + // port 443
		"\x01\x01\x02\x03\x04" // ipv4 1.2.3.4

	addr, stop := serveOne(t, server, func(sc *CommonConn) error {
		buf := make([]byte, len(vlessHeader))
		if _, err := io.ReadFull(sc, buf); err != nil {
			return err
		}
		if string(buf) != vlessHeader {
			return errString("server got unexpected vless header")
		}
		_, err := sc.Write([]byte{0x00, 0x00}) // empty-ish response prefix
		return err
	})
	defer stop()

	client := &ClientInstance{}
	if err := client.Init([][]byte{priv.PublicKey().Bytes()}, 0, 1, deterministicPadding); err != nil {
		t.Fatal(err)
	}
	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	cc, err := client.Handshake(raw)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	// Simulate VLESS Conn.Write(nil) path: first write is non-empty header bytes.
	if _, err := cc.Write([]byte(vlessHeader)); err != nil {
		t.Fatalf("write header: %v", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(cc, resp); err != nil {
		t.Fatalf("read resp (drains PeerPadding then data): %v", err)
	}
}

func TestPQZeroRTTTicketReuse(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server := &ServerInstance{}
	// secondsFrom>0 enables ticket sessions
	if err := server.Init([][]byte{priv.Bytes()}, 0, 60, 0, deterministicPadding); err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	client := &ClientInstance{}
	if err := client.Init([][]byte{priv.PublicKey().Bytes()}, 0, 1, deterministicPadding); err != nil {
		t.Fatal(err)
	}

	// 1-RTT first connection
	addr1, stop1 := serveOne(t, server, func(sc *CommonConn) error {
		buf := make([]byte, 1)
		_, err := io.ReadFull(sc, buf)
		return err
	})
	raw1, err := net.DialTimeout("tcp", addr1, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cc1, err := client.Handshake(raw1)
	if err != nil {
		t.Fatalf("1rtt: %v", err)
	}
	if _, err := cc1.Write([]byte("1")); err != nil {
		t.Fatal(err)
	}
	_ = raw1.Close()
	stop1()

	if client.Ticket == nil || len(client.PfsKey) == 0 {
		t.Fatal("expected 0-RTT ticket cached after 1-RTT")
	}

	// 0-RTT second connection
	addr2, stop2 := serveOne(t, server, func(sc *CommonConn) error {
		buf := make([]byte, 1)
		_, err := io.ReadFull(sc, buf)
		return err
	})
	defer stop2()
	raw2, err := net.DialTimeout("tcp", addr2, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw2.Close()
	cc2, err := client.Handshake(raw2)
	if err != nil {
		t.Fatalf("0rtt: %v", err)
	}
	if cc2.PreWrite == nil && cc2.AEAD == nil {
		t.Fatal("0rtt conn missing AEAD")
	}
	if _, err := cc2.Write([]byte("2")); err != nil {
		t.Fatalf("0rtt write: %v", err)
	}
}
