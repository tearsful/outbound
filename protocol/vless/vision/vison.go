// Package vision implements VLESS flow `xtls-rprx-vision` introduced by Xray-core.
package vision

import (
	"bytes"
	gotls "crypto/tls"
	"errors"
	"fmt"
	"net"
	"reflect"
	"unsafe"

	"github.com/tearsful/outbound/netproxy"
	"github.com/tearsful/outbound/protocol/vless/encryption"
	"github.com/tearsful/outbound/transport/tls"
	utls "github.com/refraction-networking/utls"
)

var ErrNotTLS13 = errors.New("XTLS Vision based on TLS 1.3 outer connection")

func NewPacketConn(conn netproxy.Conn, userUUID []byte, network string, addr string) (*PacketConn, error) {
	c, err := NewConn(conn, userUUID)
	return &PacketConn{c, network, addr}, err
}

func NewConn(conn netproxy.Conn, userUUID []byte) (*Conn, error) {
	c := &Conn{
		overlayConn:                conn,
		userUUID:                   userUUID,
		packetsToFilter:            6,
		needHandshake:              true,
		readFilterUUID:             true,
		writeFilterApplicationData: true,
	}
	c.writer = &writeWrapper{
		vision: c,
	}
	c.reader = &readWrapper{
		vision: c,
	}
	var t reflect.Type
	var p unsafe.Pointer

	// Stop at CommonConn / TLS / REALITY. Do NOT peel CommonConn away — Xray
	// AccessTLSBuffers reflects CommonConn.input/rawInput when encryption is on.
	ic := resolveVisionLayer(conn)
	switch v := ic.(type) {
	case *encryption.CommonConn:
		// Match Xray: CanSpliceCopy=3 when CommonConn sits on TLS/REALITY or XorConn.
		// Never switch to raw-TCP direct write (would bypass AEAD).
		c.disableDirect = true
		under := resolveVisionLayer(v.Conn)
		if xc, ok := under.(*encryption.XorConn); ok {
			under = resolveVisionLayer(xc.Conn)
		}
		netc, tlsConn, err := visionTLSFrom(under)
		if err != nil {
			return nil, err
		}
		c.Conn = netc
		c.tlsConn = tlsConn
		t = reflect.TypeOf(v).Elem()
		p = unsafe.Pointer(v)
	case *gotls.Conn:
		c.Conn = v.NetConn()
		c.tlsConn = v
		t = reflect.TypeOf(v).Elem()
		p = unsafe.Pointer(v)
	case *utls.UConn:
		c.Conn = v.NetConn()
		c.tlsConn = v
		t = reflect.TypeOf(v.Conn).Elem()
		p = unsafe.Pointer(v.Conn)
	case *tls.RealityUConn:
		c.Conn = v.NetConn()
		c.tlsConn = v.UConn
		t = reflect.TypeOf(v.Conn).Elem()
		p = unsafe.Pointer(v.Conn)
	default:
		return nil, fmt.Errorf("XTLS only supports TLS and REALITY directly for now: %T", ic)
	}
	i, _ := t.FieldByName("input")
	r, _ := t.FieldByName("rawInput")
	c.input = (*bytes.Reader)(unsafe.Add(p, i.Offset))
	c.rawInput = (*bytes.Buffer)(unsafe.Add(p, r.Offset))
	return c, nil
}

// resolveVisionLayer peels IntrinsicConn wrappers until CommonConn / TLS /
// REALITY / XorConn / a non-wrapper. CommonConn is a stop point so Vision can
// reflect its AEAD leftover buffers (Xray AccessTLSBuffers).
func resolveVisionLayer(conn netproxy.Conn) netproxy.Conn {
	cur := conn
	for depth := 0; cur != nil && depth < 8; depth++ {
		switch cur.(type) {
		case *encryption.CommonConn, *encryption.XorConn, *gotls.Conn, *utls.UConn, *tls.RealityUConn:
			return cur
		}
		iconn, ok := cur.(interface{ IntrinsicConn() netproxy.Conn })
		if !ok {
			return cur
		}
		next := iconn.IntrinsicConn()
		if next == nil || next == cur {
			return cur
		}
		cur = next
	}
	return cur
}

func visionTLSFrom(under netproxy.Conn) (net.Conn, netproxy.Conn, error) {
	switch v := under.(type) {
	case *gotls.Conn:
		return v.NetConn(), v, nil
	case *utls.UConn:
		return v.NetConn(), v, nil
	case *tls.RealityUConn:
		return v.NetConn(), v.UConn, nil
	default:
		// Encryption over a non-TLS underlay (rare RAW path): still allow Vision
		// padding against CommonConn buffers; version check is skipped when tlsConn is nil.
		if nc, ok := under.(net.Conn); ok {
			return nc, nil, nil
		}
		return &netproxy.FakeNetConn{Conn: under}, nil, nil
	}
}
