// Package vision implements VLESS flow `xtls-rprx-vision` introduced by Xray-core.
//
// CommonConn handling follows Xray-core (used by 3x-ui):
//   - AccessTLSBuffers reflects CommonConn.input / rawInput
//   - Vision "Direct" peels only the encryption layer (UnwrapRawConn with
//     isEncryption=true), continuing on TLS/REALITY — never raw TCP under them
//   - XorConn must not be penetrated; TCP splice is disabled (CanSpliceCopy=3)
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
	c.writer = &writeWrapper{vision: c}
	c.reader = &readWrapper{vision: c}

	var t reflect.Type
	var p unsafe.Pointer

	// Stop at CommonConn / TLS / REALITY. Do NOT peel CommonConn away — Xray
	// AccessTLSBuffers reflects CommonConn.input/rawInput when encryption is on.
	ic := resolveVisionLayer(conn)
	switch v := ic.(type) {
	case *encryption.CommonConn:
		// Xray outbound: target = commonConn for buffers; UnwrapRawConn peels
		// encryption once then keeps TLS/REALITY (or returns XorConn as-is).
		under := resolveVisionLayer(v.Conn)
		if xc, ok := under.(*encryption.XorConn); ok {
			// full-random xorConn should not be penetrated (Xray UnwrapRawConn)
			c.Conn = &netproxy.FakeNetConn{Conn: xc}
			c.disableTCPSplice = true
			c.disableDirect = true // keep traffic on overlay/AEAD+xor; no Direct switch
			if tlsUnder := resolveVisionLayer(xc.Conn); tlsUnder != nil {
				if _, tlsConn, err := visionSecurityConn(tlsUnder); err == nil {
					c.tlsConn = tlsConn
				}
			}
		} else {
			sec, tlsConn, err := visionSecurityConn(under)
			if err != nil {
				return nil, err
			}
			// Direct reads/writes use the security conn itself (TLS/REALITY),
			// matching Xray UnwrapRawConn(isEncryption=true) — NOT NetConn()/TCP.
			c.Conn = sec
			c.tlsConn = tlsConn
			c.disableTCPSplice = true // CanSpliceCopy=3 when encryption + security
		}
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

	i, ok1 := t.FieldByName("input")
	r, ok2 := t.FieldByName("rawInput")
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("XTLS Vision: missing input/rawInput on %s", t.String())
	}
	c.input = (*bytes.Reader)(unsafe.Add(p, i.Offset))
	if r.Type.Kind() == reflect.Pointer {
		// newer TLS libs may hold *bytes.Buffer; CommonConn uses value Buffer
		c.rawInput = *(**bytes.Buffer)(unsafe.Add(p, r.Offset))
	} else {
		c.rawInput = (*bytes.Buffer)(unsafe.Add(p, r.Offset))
	}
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

// visionSecurityConn returns the TLS/REALITY conn used for Vision Direct I/O
// (the security layer itself) plus the conn used for TLS 1.3 version checks.
func visionSecurityConn(under netproxy.Conn) (net.Conn, netproxy.Conn, error) {
	switch v := under.(type) {
	case *gotls.Conn:
		return v, v, nil
	case *utls.UConn:
		return v, v, nil
	case *tls.RealityUConn:
		return v, v.UConn, nil
	default:
		return nil, nil, fmt.Errorf("XTLS only supports TLS and REALITY directly for now: %T", under)
	}
}
