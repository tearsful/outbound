// Modified from https://github.com/Reality/Xray-core/blob/fbc56b88da2808e3181add4935c143e319772c93/transport/internet/reality/reality.go

package tls

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	gotls "crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/tearsful/outbound/netproxy"
	"github.com/tearsful/outbound/pkg/logger"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/net/http2"
)

var (
	// Reality_Version_* are the default ClientHello.session_id[0:3] marker when
	// the link does not set ver=/xver=. xtls/reality may enforce MinClientVer /
	// MaxClientVer against these bytes after AEAD open; the old 1.8.10 default
	// failed that check on modern panels. Per-dialer overrides come from the
	// reality URL (ver=x.y.z) so callers are not locked to one Xray release.
	Reality_Version_x byte = 25
	Reality_Version_y byte = 10
	Reality_Version_z byte = 15
)

// parseRealityClientVersion parses "x.y.z" (each 0-255) for SessionId[0:3].
func parseRealityClientVersion(s string) ([3]byte, error) {
	var out [3]byte
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 3 {
		return out, fmt.Errorf("want x.y.z")
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 8)
		if err != nil {
			return out, fmt.Errorf("component %d: %w", i, err)
		}
		out[i] = byte(n)
	}
	return out, nil
}

// realityHelloAttempts bounds local ClientHello rebuilds for randomized
// fingerprints that omit a TLS 1.3 key share on many draws.
const realityHelloAttempts = 16

// realityBothShapesBackoff suppresses probing the alternate ClientHello shape
// (classic X25519 vs X25519MLKEM768) after both shapes failed.
const realityBothShapesBackoff = 5 * time.Minute

// realitySealAuth seals the REALITY authentication payload into the ClientHello
// session ID. Servers always open this payload with AES-GCM (Xray / sing-box),
// regardless of which AEAD the fingerprint offers first. Deriving ChaCha20 from
// aesgcmPreferred(hello.CipherSuites) breaks randomized fingerprints.
func realitySealAuth(hello *utls.PubClientHelloMsg, authKey []byte) error {
	if hello == nil {
		return errors.New("REALITY: nil ClientHello")
	}
	block, err := aes.NewCipher(authKey)
	if err != nil {
		return fmt.Errorf("REALITY: build AES block: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("REALITY: build AES-GCM: %w", err)
	}
	aead.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:], hello.SessionId)
	return nil
}

type RealityUConn struct {
	*utls.UConn
	ServerName    string
	AuthKey       []byte
	Verified      bool
	Mldsa65Verify []byte // optional PQ cert extra verification (Xray pqv / mldsa65Verify)
}

var (
	realityPeerCertificatesFieldOnce sync.Once
	realityPeerCertificatesField     reflect.StructField
	realityPeerCertificatesFieldErr  error
)

func realityPeerCertificatesFieldInfo() (reflect.StructField, error) {
	realityPeerCertificatesFieldOnce.Do(func() {
		field, ok := reflect.TypeOf((*utls.Conn)(nil)).Elem().FieldByName("peerCertificates")
		if !ok {
			realityPeerCertificatesFieldErr = errors.New("REALITY: utls.Conn peerCertificates field unavailable")
			return
		}
		if field.Type != reflect.TypeOf([]*x509.Certificate{}) {
			realityPeerCertificatesFieldErr = fmt.Errorf(
				"REALITY: unexpected utls.Conn peerCertificates type: %v",
				field.Type,
			)
			return
		}
		realityPeerCertificatesField = field
	})
	return realityPeerCertificatesField, realityPeerCertificatesFieldErr
}

func realityPeerCertificates(conn *utls.Conn) ([]*x509.Certificate, error) {
	if conn == nil {
		return nil, errors.New("REALITY: nil uTLS connection")
	}
	field, err := realityPeerCertificatesFieldInfo()
	if err != nil {
		return nil, err
	}
	certs := *(*[]*x509.Certificate)(unsafe.Add(unsafe.Pointer(conn), field.Offset))
	if len(certs) == 0 {
		return nil, errors.New("REALITY: missing peer certificates")
	}
	return certs, nil
}

func (c *RealityUConn) VerifyPeerCertificate(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	if c == nil || c.UConn == nil {
		return errors.New("REALITY: nil uTLS connection")
	}
	certs, err := realityPeerCertificates(c.Conn)
	if err != nil {
		return err
	}
	if pub, ok := certs[0].PublicKey.(ed25519.PublicKey); ok {
		h := hmac.New(sha512.New, c.AuthKey)
		h.Write(pub)
		if bytes.Equal(h.Sum(nil), certs[0].Signature) {
			// Match Xray: when mldsa65Verify/pqv is set, HMAC alone is not enough.
			if len(c.Mldsa65Verify) > 0 {
				if len(certs[0].Extensions) > 0 &&
					c.HandshakeState.Hello != nil && c.HandshakeState.ServerHello != nil {
					h.Write(c.HandshakeState.Hello.Raw)
					h.Write(c.HandshakeState.ServerHello.Raw)
					verify, uerr := mldsa65.Scheme().UnmarshalBinaryPublicKey(c.Mldsa65Verify)
					if uerr == nil {
						if pk, ok := verify.(*mldsa65.PublicKey); ok &&
							mldsa65.Verify(pk, h.Sum(nil), nil, certs[0].Extensions[0].Value) {
							c.Verified = true
							return nil
						}
					}
				}
				// HMAC matched but ML-DSA failed — fall through to std verify (usually fails).
			} else {
				c.Verified = true
				return nil
			}
		}
	}
	opts := x509.VerifyOptions{
		DNSName:       c.ServerName,
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(opts); err != nil {
		return err
	}
	return nil
}

type Reality struct {
	infoWriter io.Writer

	nextDialer  netproxy.Dialer
	serverName  string
	fingerprint *utls.ClientHelloID
	shortId     [8]byte
	publicKey   *ecdh.PublicKey
	spiderX     string
	spiderY     []int64
	// clientVer is written to SessionId[0:3]. Override with link ver=/xver=.
	clientVer [3]byte
	// mldsa65Verify is the optional ML-DSA-65 public key (share-link pqv=).
	mldsa65Verify []byte

	// pqHybrid remembers whether this server authenticated with the
	// fingerprint's original ClientHello (keeping X25519MLKEM768). Default is
	// the classic shape (dropHybridKeyShare). A failed auth retries the other
	// shape once; newest REALITY servers require the hybrid share while older
	// PQ-aware ones reject it.
	pqHybrid atomic.Bool
	// pqRetryAfter suppresses the second-shape probe until this UNIX time once
	// both shapes failed.
	pqRetryAfter atomic.Int64
}

// dropHybridKeyShare removes the post-quantum X25519MLKEM768 group from the
// ClientHello (key share + supported_groups). REALITY seals auth with the
// classic X25519 share before the server picks a group; advertising MLKEM
// makes Chrome-auto fingerprints fail against typical REALITY servers.
func dropHybridKeyShare(uConn *utls.UConn) {
	if uConn == nil {
		return
	}
	changed := false
	for _, ext := range uConn.Extensions {
		switch e := ext.(type) {
		case *utls.KeyShareExtension:
			kept := e.KeyShares[:0]
			for _, share := range e.KeyShares {
				if share.Group == utls.X25519MLKEM768 {
					changed = true
					continue
				}
				kept = append(kept, share)
			}
			e.KeyShares = kept
		case *utls.SupportedCurvesExtension:
			kept := e.Curves[:0]
			for _, curve := range e.Curves {
				if curve == utls.X25519MLKEM768 {
					changed = true
					continue
				}
				kept = append(kept, curve)
			}
			e.Curves = kept
		}
	}
	if !changed {
		return
	}
	if err := uConn.BuildHandshakeState(); err != nil {
		logger.Logger.WithError(err).Warn("REALITY: failed to rebuild ClientHello without X25519MLKEM768")
	}
}

// realityECDHEKey returns the TLS 1.3 ECDHE private key used by REALITY.
// Newer uTLS versions populate KeyShareKeys and may leave the deprecated
// EcdheKey field unset (Chrome Auto + MLKEM), which previously surfaced as
// "nil ecdheKey" after every dial.
func realityECDHEKey(state *utls.PubClientHandshakeState) *ecdh.PrivateKey {
	if state == nil {
		return nil
	}
	if keyShareKeys := state.State13.KeyShareKeys; keyShareKeys != nil {
		if keyShareKeys.Ecdhe != nil {
			return keyShareKeys.Ecdhe
		}
		if keyShareKeys.MlkemEcdhe != nil {
			return keyShareKeys.MlkemEcdhe
		}
	}
	return state.State13.EcdheKey // nolint:staticcheck
}

func NewReality(s string, d netproxy.Dialer) (*Reality, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("NewReality: %w", err)
	}

	x := &Reality{
		nextDialer: d,
		clientVer: [3]byte{
			Reality_Version_x,
			Reality_Version_y,
			Reality_Version_z,
		},
	}

	query := u.Query()
	x.serverName = query.Get("sni")
	ver := query.Get("ver")
	if ver == "" {
		ver = query.Get("xver")
	}
	if ver != "" {
		parsed, perr := parseRealityClientVersion(ver)
		if perr != nil {
			return nil, fmt.Errorf("invalid reality ver %q: %w", ver, perr)
		}
		x.clientVer = parsed
	}
	_, err = hex.Decode(x.shortId[:], []byte(query.Get("sid")))
	if err != nil {
		return nil, fmt.Errorf("invalid reality sid")
	}
	_publicKey := query.Get("pbk")
	const x25519ScalarSize = 32
	var publicKey [x25519ScalarSize]byte
	_, err = base64.RawURLEncoding.Decode(publicKey[:], []byte(_publicKey))
	if err != nil {
		return nil, fmt.Errorf("invalid reality pbk")
	}
	x.publicKey, err = ecdh.X25519().NewPublicKey(publicKey[:])
	if err != nil {
		return nil, fmt.Errorf("REALITY: publicKey == nil: %w", err)
	}
	// pqv / mldsa65Verify: ML-DSA-65 public key for Reality cert extra verification.
	pqv := query.Get("pqv")
	if pqv == "" {
		pqv = query.Get("mldsa65Verify")
	}
	if pqv != "" {
		raw, derr := base64.RawURLEncoding.DecodeString(pqv)
		if derr != nil {
			raw, derr = base64.URLEncoding.DecodeString(pqv)
		}
		if derr != nil {
			return nil, fmt.Errorf("invalid reality pqv/mldsa65Verify: %w", derr)
		}
		if len(raw) != 1952 {
			return nil, fmt.Errorf("invalid reality pqv length: got %d, want 1952", len(raw))
		}
		x.mldsa65Verify = raw
	}
	x.spiderX, _ = url.QueryUnescape(query.Get("spx"))
	_fingerprint := query.Get("fp")

	if x.serverName == "" {
		x.serverName = u.Hostname()
	} else if strings.ToLower(x.serverName) == "nosni" { // If ServerName is set to "nosni", we set it empty.
		x.serverName = ""
	}

	x.fingerprint, err = nameToUtlsClientHelloID(_fingerprint)
	if err != nil {
		return nil, fmt.Errorf("failed to get fingerprint: %w", err)
	}

	if x.spiderX == "" {
		x.spiderX = "/"
	}
	if x.spiderX[0] != '/' {
		return nil, fmt.Errorf(`invalid "spiderX": %v`, x.spiderX)
	}
	x.spiderY = make([]int64, 10)
	// spiderX comes from the subscription (?spx=); reject malformed values at
	// load time instead of panicking when cover-traffic GETs are built.
	tmpU, err := url.Parse(x.spiderX)
	if err != nil {
		return nil, fmt.Errorf("REALITY: invalid spiderX %q: %w", x.spiderX, err)
	}
	q := tmpU.Query()
	parse := func(param string, index int) {
		if q.Get(param) != "" {
			s := strings.Split(q.Get(param), "-")
			if len(s) == 1 {
				x.spiderY[index], _ = strconv.ParseInt(s[0], 10, 64)
				x.spiderY[index+1], _ = strconv.ParseInt(s[0], 10, 64)
			} else {
				x.spiderY[index], _ = strconv.ParseInt(s[0], 10, 64)
				x.spiderY[index+1], _ = strconv.ParseInt(s[1], 10, 64)
			}
		}
		q.Del(param)
	}
	parse("p", 0) // padding
	parse("c", 2) // concurrency
	parse("t", 4) // times
	parse("i", 6) // interval
	parse("r", 8) // return
	// Strip spider schedule params from spiderX itself (cover-traffic path),
	// not from the outer dial URL in u.
	tmpU.RawQuery = q.Encode()
	x.spiderX = tmpU.String()
	// x.infoWriter = logger.Logger.WriterLevel(logrus.TraceLevel)
	// logrus.Printf("%#v", x)
	// Match current Xray: keep the fingerprint hello, including X25519MLKEM768.
	// Stripping that share makes current REALITY servers answer with the real
	// certificate ("processed invalid connection"). Classic shape is only a fallback.
	x.pqHybrid.Store(true)
	return x, nil
}

func (x *Reality) DialContext(ctx context.Context, network, addr string) (c netproxy.Conn, err error) {
	magicNetwork, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}
	switch magicNetwork.Network {
	case "tcp":
		// logrus.Printf("%#v, %T, %v", x.nextDialer, magicNetwork.Network, addr)
		c, err := x.nextDialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, fmt.Errorf("[REALITY]: dial to %s: %w", addr, err)
		}
		retry := 1
		retryHybrid := false
		hybridHello := x.pqHybrid.Load()
	retryHandshake:
		uConn := &RealityUConn{Mldsa65Verify: x.mldsa65Verify}
		utlsConfig := &utls.Config{
			VerifyPeerCertificate:  uConn.VerifyPeerCertificate,
			ServerName:             x.serverName,
			InsecureSkipVerify:     true,
			SessionTicketsDisabled: true,
			KeyLogWriter:           x.infoWriter,
		}
		uConn.ServerName = utlsConfig.ServerName
		uConn.UConn = utls.UClient(&netproxy.FakeNetConn{
			Conn:  c,
			LAddr: nil,
			RAddr: nil,
		}, utlsConfig, *x.fingerprint)
		{
			err = uConn.BuildHandshakeState()
			if err != nil {
				_ = c.Close()
				return nil, err
			}
			// Classic shape strips MLKEM so AuthKey matches older REALITY
			// servers. Hybrid shape keeps Chrome Auto's X25519MLKEM768 for
			// servers that reject the classic hello as a probe.
			if !hybridHello {
				dropHybridKeyShare(uConn.UConn)
			}
			hello := uConn.HandshakeState.Hello
			hello.SessionId = make([]byte, 32)
			copy(hello.Raw[39:], hello.SessionId) // the fixed location of `Session ID`
			hello.SessionId[0] = x.clientVer[0]
			hello.SessionId[1] = x.clientVer[1]
			hello.SessionId[2] = x.clientVer[2]
			hello.SessionId[3] = 0 // reserved
			binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
			copy(hello.SessionId[8:], x.shortId[:])
			ecdheKey := realityECDHEKey(&uConn.HandshakeState)
			if ecdheKey == nil {
				if retry >= realityHelloAttempts {
					_ = c.Close()
					return nil, fmt.Errorf("REALITY: fingerprint %s %s does not provide a usable TLS 1.3 key share", x.fingerprint.Client, x.fingerprint.Version)
				}
				retry++
				goto retryHandshake // rebuild hello; underlay stays open
			}
			uConn.AuthKey, _ = ecdheKey.ECDH(x.publicKey)
			if uConn.AuthKey == nil {
				_ = c.Close()
				return nil, errors.New("REALITY: SharedKey == nil")
			}
			if _, err := hkdf.New(sha256.New, uConn.AuthKey, hello.Random[:20], []byte("REALITY")).Read(uConn.AuthKey); err != nil {
				_ = c.Close()
				return nil, err
			}
			if err := realitySealAuth(hello, uConn.AuthKey); err != nil {
				_ = c.Close()
				return nil, err
			}
		}
		if err := uConn.HandshakeContext(ctx); err != nil {
			_ = c.Close()
			return nil, err
		}
		if !uConn.Verified {
			// Server answered as the real website: authentication payload was
			// rejected. Retry once with the other ClientHello shape.
			if !retryHybrid && (hybridHello || time.Now().Unix() >= x.pqRetryAfter.Load()) {
				retryHybrid = true
				hybridHello = !hybridHello
				_ = c.Close()
				if next, dialErr := x.nextDialer.DialContext(ctx, network, addr); dialErr == nil {
					c = next
					retry = 1
					goto retryHandshake
				}
			}
			x.pqRetryAfter.Store(time.Now().Add(realityBothShapesBackoff).Unix())
			go func() {
				defer func() {
					if r := recover(); r != nil {
						logger.Logger.WithFields(map[string]any{
							"server_name": uConn.ServerName,
							"panic":       fmt.Sprint(r),
							"stack":       string(debug.Stack()),
						}).Error("REALITY: panic in spider goroutine")
					}
				}()
				client := &http.Client{
					Transport: &http2.Transport{
						DialTLSContext: func(ctx context.Context, network, addr string, cfg *gotls.Config) (net.Conn, error) {
							return uConn, nil
						},
					},
				}
				prefix := []byte("https://" + uConn.ServerName)
				maps.Lock()
				if maps.maps == nil {
					maps.maps = make(map[string]map[string]bool)
				}
				paths := maps.maps[uConn.ServerName]
				if paths == nil {
					paths = make(map[string]bool)
					paths[x.spiderX] = true
					maps.maps[uConn.ServerName] = paths
				}
				firstURL := string(prefix) + getPathLocked(paths)
				maps.Unlock()
				get := func(first bool) {
					var (
						req  *http.Request
						resp *http.Response
						err  error
						body []byte
					)
					if first {
						req, _ = http.NewRequest("GET", firstURL, nil)
					} else {
						maps.Lock()
						req, _ = http.NewRequest("GET", string(prefix)+getPathLocked(paths), nil)
						maps.Unlock()
					}
					req.Header.Set("User-Agent", x.fingerprint.Client)
					times := 1
					if !first {
						times = int(randBetween(x.spiderY[4], x.spiderY[5]))
					}
					for j := 0; j < times; j++ {
						if !first && j == 0 {
							req.Header.Set("Referer", firstURL)
						}
						req.AddCookie(&http.Cookie{Name: "padding", Value: strings.Repeat("0", int(randBetween(x.spiderY[0], x.spiderY[1])))})
						if resp, err = client.Do(req); err != nil {
							break
						}
						req.Header.Set("Referer", req.URL.String())
						if body, err = io.ReadAll(resp.Body); err != nil {
							break
						}
						maps.Lock()
						for _, m := range href.FindAllSubmatch(body, -1) {
							m[1] = bytes.TrimPrefix(m[1], prefix)
							if !bytes.Contains(m[1], dot) {
								paths[string(m[1])] = true
							}
						}
						req.URL.Path = getPathLocked(paths)
						maps.Unlock()
						if !first {
							time.Sleep(time.Duration(randBetween(x.spiderY[6], x.spiderY[7])) * time.Millisecond)
						}
					}
				}
				get(true)
				concurrency := int(randBetween(x.spiderY[2], x.spiderY[3]))
				for i := 0; i < concurrency; i++ {
					go get(false)
				}
			}()
			time.Sleep(time.Duration(randBetween(x.spiderY[8], x.spiderY[9])) * time.Millisecond)
			return nil, errors.New("REALITY: processed invalid connection")
		}
		x.pqHybrid.Store(hybridHello)
		x.pqRetryAfter.Store(0)
		return uConn, nil

	case "udp":
		return nil, fmt.Errorf("%w: Reality+udp", netproxy.UnsupportedTunnelTypeError)
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}

}

var (
	href = regexp.MustCompile(`href="([/h].*?)"`)
	dot  = []byte(".")
)

var maps struct {
	sync.Mutex
	maps map[string]map[string]bool
}

func getPathLocked(paths map[string]bool) string {
	stopAt := int(randBetween(0, int64(len(paths)-1)))
	i := 0
	for s := range paths {
		if i == stopAt {
			return s
		}
		i++
	}
	return "/"
}

func randBetween(left int64, right int64) int64 {
	if left == right {
		return left
	}
	bigInt, _ := rand.Int(rand.Reader, big.NewInt(right-left))
	return left + bigInt.Int64()
}

func (x *Reality) UnwrapDialer() netproxy.Dialer {
	return x.nextDialer
}
