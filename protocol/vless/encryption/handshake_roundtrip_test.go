package encryption

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"testing"
	"time"
)

// deterministicPadding avoids CreatPadding's default multi-hundred-ms sleeps.
const deterministicPadding = "100-35-35.100-0-0.100-0-0"

func serveOne(t *testing.T, server *ServerInstance, handle func(*CommonConn) error) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		sc, err := server.Handshake(conn)
		if err != nil {
			errCh <- err
			return
		}
		errCh <- handle(sc)
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("server side: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server handshake timeout")
		}
	}
}

func TestHandshakeRoundTripX25519(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server := &ServerInstance{}
	if err := server.Init([][]byte{priv.Bytes()}, 0, 1, 0, deterministicPadding); err != nil {
		t.Fatalf("server init: %v", err)
	}
	defer server.Close()

	addr, stop := serveOne(t, server, func(sc *CommonConn) error {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(sc, buf); err != nil {
			return err
		}
		if string(buf) != "hello" {
			return errString("server got " + string(buf))
		}
		_, err := sc.Write([]byte("world"))
		return err
	})
	defer stop()

	pub := priv.PublicKey().Bytes()
	client := &ClientInstance{}
	if err := client.Init([][]byte{pub}, 0, 1, deterministicPadding); err != nil {
		t.Fatalf("client init: %v", err)
	}
	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	cc, err := client.Handshake(raw)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if _, err := cc.Write([]byte("hello")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(cc, buf); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(buf) != "world" {
		t.Fatalf("client got %q", buf)
	}
}

func TestHandshakeRoundTripMLKEM(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	server := &ServerInstance{}
	if err := server.Init([][]byte{dk.Bytes()}, 0, 1, 0, deterministicPadding); err != nil {
		t.Fatalf("server init: %v", err)
	}
	defer server.Close()

	addr, stop := serveOne(t, server, func(sc *CommonConn) error {
		buf := make([]byte, 4)
		if _, err := io.ReadFull(sc, buf); err != nil {
			return err
		}
		_, err := sc.Write([]byte("pong"))
		return err
	})
	defer stop()

	pub := dk.EncapsulationKey().Bytes()
	client := &ClientInstance{}
	if err := client.Init([][]byte{pub}, 0, 1, deterministicPadding); err != nil {
		t.Fatalf("client init: %v", err)
	}
	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	cc, err := client.Handshake(raw)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if _, err := cc.Write([]byte("ping")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(cc, buf); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(buf) != "pong" {
		t.Fatalf("client got %q", buf)
	}
}

func TestHandshakeRoundTripRandomXorMode(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server := &ServerInstance{}
	if err := server.Init([][]byte{priv.Bytes()}, 2, 1, 0, deterministicPadding); err != nil {
		t.Fatalf("server init: %v", err)
	}
	defer server.Close()

	addr, stop := serveOne(t, server, func(sc *CommonConn) error {
		buf := make([]byte, 4)
		if _, err := io.ReadFull(sc, buf); err != nil {
			return err
		}
		_, err := sc.Write([]byte("ok!!"))
		return err
	})
	defer stop()

	client := &ClientInstance{}
	if err := client.Init([][]byte{priv.PublicKey().Bytes()}, 2, 1, deterministicPadding); err != nil {
		t.Fatalf("client init: %v", err)
	}
	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	cc, err := client.Handshake(raw)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if _, err := cc.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(cc, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ok!!" {
		t.Fatalf("got %q", buf)
	}
}

func TestHandshakeRoundTripXorPubDualKey(t *testing.T) {
	priv1, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	priv2, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server := &ServerInstance{}
	if err := server.Init([][]byte{priv1.Bytes(), priv2.Bytes()}, 1, 1, 0, deterministicPadding); err != nil {
		t.Fatalf("server init: %v", err)
	}
	defer server.Close()

	addr, stop := serveOne(t, server, func(sc *CommonConn) error {
		buf := make([]byte, 3)
		if _, err := io.ReadFull(sc, buf); err != nil {
			return err
		}
		_, err := sc.Write([]byte("ack"))
		return err
	})
	defer stop()

	client := &ClientInstance{}
	if err := client.Init([][]byte{priv1.PublicKey().Bytes(), priv2.PublicKey().Bytes()}, 1, 1, deterministicPadding); err != nil {
		t.Fatalf("client init: %v", err)
	}
	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	cc, err := client.Handshake(raw)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if _, err := cc.Write([]byte("req")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err := io.ReadFull(cc, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ack" {
		t.Fatalf("got %q", buf)
	}
}

func TestParseEncryptionTrailingWithPadding(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	rest := "100-35-35.100-0-0." + b64
	pad, keys, err := ParseEncryptionTrailing(rest)
	if err != nil {
		t.Fatal(err)
	}
	if pad != "100-35-35.100-0-0" {
		t.Fatalf("padding=%q", pad)
	}
	if len(keys) != 1 || len(keys[0]) != 32 {
		t.Fatalf("keys=%d", len(keys))
	}
}

func TestParseClientEncryptionFullString(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	raw := "mlkem768x25519plus.xorpub.0rtt.100-35-35.100-0-0." + b64
	cfg, err := ParseClientEncryption(raw)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.XorMode != 1 || cfg.Seconds != 1 {
		t.Fatalf("cfg=%+v", cfg)
	}
	if cfg.Padding != "100-35-35.100-0-0" {
		t.Fatalf("padding=%q", cfg.Padding)
	}
	if len(cfg.NfsPKeys) != 1 {
		t.Fatalf("keys=%d", len(cfg.NfsPKeys))
	}
}

type errString string

func (e errString) Error() string { return string(e) }
