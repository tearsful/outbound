package vless

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/tearsful/outbound/netproxy"
	"github.com/tearsful/outbound/protocol"
	"github.com/tearsful/outbound/protocol/vless/encryption"
	"github.com/tearsful/outbound/protocol/vless/vision"
	"github.com/tearsful/outbound/protocol/vmess"
	tlsTransport "github.com/tearsful/outbound/transport/tls"
	"github.com/tearsful/outbound/transport/xhttp"
)

const (
	XRV = "xtls-rprx-vision"
	// 添加更多 Xray-core 兼容的流控制选项
	FlowVisionReality = "xtls-rprx-vision-udp443"
	FlowOrigin        = "xtls-rprx-origin"
	FlowOriginUDP443  = "xtls-rprx-origin-udp443"
	FlowDirect        = "xtls-rprx-direct"
	FlowDirectUDP443  = "xtls-rprx-direct-udp443"
	FlowSplice        = "xtls-rprx-splice"
	FlowSpliceUDP443  = "xtls-rprx-splice-udp443"
	// 额外的流控制类型（Xray-core 支持的）
	FlowVisionRealityTCP = "xtls-rprx-vision-tcp443"

	// 支持的加密模式
	// EncryptionNone 定义在 types.go，避免重复声明
	EncryptionMLKEM768X25519Plus = "mlkem768x25519plus.native.0rtt"

	// 传输类型
	TransportXHTTP = "xhttp"
)

func init() {
	protocol.Register("vless", NewDialer)
}

type Dialer struct {
	proxyAddress string
	nextDialer   netproxy.Dialer
	metadata     protocol.Metadata
	flow         string
	xudp         bool
	key          []byte
	// 新增 Xray-core 兼容参数
	encryption      string
	level           uint32
	fallbacks       []Fallback
	fallbackManager *FallbackManager
	// Post-Quantum Encryption 支持
	pqeEncryption *encryption.PostQuantumEncryption
	pqeMu         sync.Mutex
	pqePadding    string
	mldsa65Auth   *encryption.MLDSA65Auth
	// XHTTP 传输支持
	transportType string
	xhttpConfig   *xhttp.XHTTPConfig
	// Xray-core PQ/0-RTT 相关
	o0rttToken string
	pqv        string
	nfsKeys    [][]byte
}

func NewDialer(nextDialer netproxy.Dialer, header protocol.Header) (netproxy.Dialer, error) {
	metadata := protocol.Metadata{
		IsClient: header.IsClient,
	}
	//log.Trace("vless.NewDialer: metadata: %v, password: %v", metadata, password)
	id, err := Password2Key(header.Password)
	if err != nil {
		return nil, err
	}
	flow := header.Feature1
	switch flow {
	case XRV, FlowVisionReality, FlowOrigin, FlowOriginUDP443, FlowDirect, FlowDirectUDP443, FlowSplice, FlowSpliceUDP443, FlowVisionRealityTCP:
		if !metadata.IsClient {
			return nil, fmt.Errorf("unsupported server mode xtls flow type: %v", flow)
		}
	case "":
	default:
		return nil, fmt.Errorf("unsupported xtls flow type: %v", flow)
	}
	// 确定是否启用 XUDP，支持更多流控制类型
	enableXUDP := false
	if flowStr, ok := flow.(string); ok {
		switch flowStr {
		case XRV, FlowVisionReality, FlowOrigin, FlowOriginUDP443, FlowDirect, FlowDirectUDP443, FlowSplice, FlowSpliceUDP443, FlowVisionRealityTCP:
			enableXUDP = true
		}
	}

	fallbacks := []Fallback{} // 空的回退配置，可以通过配置扩展
	fallbackManager := NewFallbackManager(fallbacks)

	// 解析加密模式（支持从 Feature2 注入）
	encryptionMode := EncryptionNone
	if header.Feature2 != nil {
		if enc, ok := header.Feature2.(string); ok {
			encryptionMode = enc
		}
	}

	// 解析传输类型（支持从 Feature3 注入）
	transportType := "tcp"
	if header.Feature3 != nil {
		if tr, ok := header.Feature3.(string); ok {
			transportType = tr
		}
	}

	// XTLS vision/origin splice semantics need a raw TLS/TCP stream; XHTTP framing is incompatible.
	if transportType == TransportXHTTP {
		switch flow {
		case XRV, FlowVisionReality, FlowVisionRealityTCP, FlowOrigin, FlowOriginUDP443, FlowDirect, FlowDirectUDP443, FlowSplice, FlowSpliceUDP443:
			return nil, fmt.Errorf("vless: xtls flow %q is incompatible with xhttp transport", flow)
		}
	}

	// 读取 pqv / 0-RTT remnant / NfsPKeys（密钥可能在 Extra 或 encryption 串内）
	var o0rttToken, pqv string
	var nfsPKeysCsv, encryptionRemnant string
	if header.Extra != nil {
		if v, ok := header.Extra["o0rtt"]; ok {
			o0rttToken = v
		}
		if v, ok := header.Extra["pqv"]; ok {
			pqv = v
		}
		if v, ok := header.Extra["NfsPKeys"]; ok {
			nfsPKeysCsv = v
		}
		if v, ok := header.Extra["encryption_remnant"]; ok {
			encryptionRemnant = v
		}
	}

	var parsedNfsKeys [][]byte
	var pqePadding string
	if keys, err := ParseNfsPKeysCSVBase64(nfsPKeysCsv); err == nil {
		parsedNfsKeys = keys
	}
	if encryptionRemnant != "" {
		if pad, keys, err := encryption.ParseEncryptionTrailing(encryptionRemnant); err == nil {
			if pqePadding == "" {
				pqePadding = pad
			}
			if len(parsedNfsKeys) == 0 {
				parsedNfsKeys = keys
			}
			// remnant 常被旧链路误标为 o0rtt；解析出密钥后清掉，避免污染真实 ticket 字段
			if len(keys) > 0 && o0rttToken == encryptionRemnant {
				o0rttToken = ""
			}
		}
	}
	// 兼容：旧链路把 encryption 密钥误塞进 o0rtt
	if len(parsedNfsKeys) == 0 && o0rttToken != "" {
		if pad, keys, err := encryption.ParseEncryptionTrailing(o0rttToken); err == nil && len(keys) > 0 {
			parsedNfsKeys = keys
			if pqePadding == "" {
				pqePadding = pad
			}
			o0rttToken = ""
		}
	}
	if cfg, perr := encryption.ParseClientEncryption(encryptionMode); perr == nil {
		if pqePadding == "" {
			pqePadding = cfg.Padding
		}
		if len(cfg.NfsPKeys) > 0 {
			parsedNfsKeys = cfg.NfsPKeys
		}
	}

	// 初始化 Post-Quantum Encryption。与 Xray 一致：mlkem 模式必须在创建时具备 NFS 公钥
	//（来自 encryption= 内嵌、Extra NfsPKeys / remnant）。缺钥则直接失败，避免导入成功却拨号 EOF。
	var pqeEncryption *encryption.PostQuantumEncryption
	if encryption.IsMLKEMEncryption(encryptionMode) {
		pqeEncryption, err = encryption.NewPostQuantumEncryption(encryptionMode, parsedNfsKeys, pqePadding)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize post-quantum encryption: %v", err)
		}
	}

	// 初始化 MLDSA65 认证（如果提供）
	var mldsa65Auth *encryption.MLDSA65Auth
	if header.Feature4 != nil && header.Feature5 != nil {
		if seed, ok1 := header.Feature4.(string); ok1 {
			if verifyKey, ok2 := header.Feature5.(string); ok2 {
				var err error
				mldsa65Auth, err = encryption.NewMLDSA65AuthFromBase64(seed, verifyKey)
				if err != nil {
					return nil, fmt.Errorf("failed to initialize MLDSA65 auth: %v", err)
				}
			}
		}
	}
	// pqv（1952 字节）是 MLDSA65 验签公钥；仅在尚未通过 Feature4/5 初始化时尝试
	if mldsa65Auth == nil && pqv != "" && header.Feature4 != nil {
		if seed, ok := header.Feature4.(string); ok && seed != "" {
			if auth, aerr := encryption.NewMLDSA65AuthFromBase64(seed, pqv); aerr == nil {
				mldsa65Auth = auth
			}
		}
	}

	// 初始化 XHTTP 配置（如果使用 XHTTP 传输）
	var xhttpConfig *xhttp.XHTTPConfig
	if transportType == TransportXHTTP {
		xhttpConfig, err = xhttp.ParseXHTTPConfig(header.ProxyAddress)
		if err != nil {
			return nil, fmt.Errorf("failed to parse XHTTP config: %v", err)
		}
		// 从 Extra 携带的 xhttp 参数补充配置
		if header.Extra != nil {
			if v, ok := header.Extra["xhttp.path"]; ok && v != "" {
				xhttpConfig.Path = v
			}
			if v, ok := header.Extra["xhttp.mode"]; ok && v != "" {
				xhttpConfig.Mode = v
			}
			if v, ok := header.Extra["xhttp.headers"]; ok && v != "" {
				// 解析 CSV 头部列表: k:v,k2:v2
				if xhttpConfig.Headers == nil {
					xhttpConfig.Headers = map[string]string{}
				}
				for _, part := range strings.Split(v, ",") {
					kv := strings.SplitN(strings.TrimSpace(part), ":", 2)
					if len(kv) == 2 {
						xhttpConfig.Headers[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
					}
				}
			}
			if v, ok := header.Extra["xhttp.serverName"]; ok && v != "" {
				xhttpConfig.ServerName = v
			}
			if v, ok := header.Extra["xhttp.allowInsecure"]; ok && (v == "1" || strings.EqualFold(v, "true")) {
				xhttpConfig.AllowInsecure = true
			}
		}
	}

	return &Dialer{
		proxyAddress:    header.ProxyAddress,
		nextDialer:      nextDialer,
		metadata:        metadata,
		flow:            flow.(string),
		xudp:            enableXUDP,
		key:             id,
		encryption:      encryptionMode,
		level:           0, // 默认用户级别
		fallbacks:       fallbacks,
		fallbackManager: fallbackManager,
		pqeEncryption:   pqeEncryption,
		pqePadding:      pqePadding,
		mldsa65Auth:     mldsa65Auth,
		transportType:   transportType,
		xhttpConfig:     xhttpConfig,
		o0rttToken:      o0rttToken,
		pqv:             pqv,
		nfsKeys:         parsedNfsKeys,
	}, nil
}

// ensurePQE lazily initializes PQ encryption once NFS public keys are available.
func (d *Dialer) ensurePQE(extraKeys [][]byte) error {
	if d == nil || !encryption.IsMLKEMEncryption(d.encryption) {
		return nil
	}
	d.pqeMu.Lock()
	defer d.pqeMu.Unlock()
	if d.pqeEncryption != nil {
		return nil
	}
	keys := d.nfsKeys
	if len(keys) == 0 {
		keys = extraKeys
	}
	if len(keys) == 0 {
		if cached, ok := defaultNfsKeyCache.Get(d.proxyAddress); ok {
			keys = cached
		}
	}
	// keys 可为空：NewPostQuantumEncryption 会再从 encryption= 串解析内嵌公钥
	pqe, err := encryption.NewPostQuantumEncryption(d.encryption, keys, d.pqePadding)
	if err != nil {
		return err
	}
	if len(keys) > 0 {
		d.nfsKeys = keys
	}
	d.pqeEncryption = pqe
	return nil
}

func (d *Dialer) handshakePQE(conn netproxy.Conn) (netproxy.Conn, error) {
	if d == nil || !encryption.IsMLKEMEncryption(d.encryption) {
		return conn, nil
	}
	if err := d.ensurePQE(nil); err != nil {
		return nil, err
	}
	return d.pqeEncryption.Handshake(conn)
}

// PQEncryptionEnabled reports whether the dialer has an initialized PQ tunnel.
func (d *Dialer) PQEncryptionEnabled() bool {
	return d != nil && d.pqeEncryption != nil
}

// EncryptionParam returns the raw encryption= value.
func (d *Dialer) EncryptionParam() string {
	if d == nil {
		return ""
	}
	return d.encryption
}

func (d *Dialer) DialTcp(ctx context.Context, addr string) (c netproxy.Conn, err error) {
	return d.DialContext(ctx, "tcp", addr)
}

func (d *Dialer) DialUdp(ctx context.Context, addr string) (c netproxy.PacketConn, err error) {
	pktConn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	return pktConn.(netproxy.PacketConn), nil
}

func (d *Dialer) DialContext(ctx context.Context, network string, addr string) (c netproxy.Conn, err error) {
	magicNetwork, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}

	// 如果使用 XHTTP 传输，直接使用 XHTTP 拨号器
	if d.transportType == TransportXHTTP {
		return d.dialXHTTP(ctx, *magicNetwork, addr)
	}

	switch magicNetwork.Network {
	case "tcp", "udp":
		if d.nextDialer == nil {
			return nil, fmt.Errorf("vless: next dialer is nil")
		}
		mdata, err := protocol.ParseMetadata(addr)
		if err != nil {
			return nil, err
		}
		mdata.IsClient = d.metadata.IsClient

		tcpNetwork := netproxy.MagicNetwork{
			Network: "tcp",
			Mark:    magicNetwork.Mark,
			Mptcp:   magicNetwork.Mptcp,
		}.Encode()
		conn, err := d.nextDialer.DialContext(ctx, tcpNetwork, d.proxyAddress)
		if err != nil {
			return nil, err
		}

		// 如果使用 Post-Quantum Encryption，执行握手并替换底层连接
		if encryption.IsMLKEMEncryption(d.encryption) {
			conn, err = d.handshakePQE(conn)
			if err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("post-quantum encryption handshake failed: %v", err)
			}
		}

		conn, err = NewConn(conn, Metadata{
			Metadata:   vmess.Metadata{Metadata: mdata, Network: magicNetwork.Network},
			Flow:       d.flow,
			Mux:        magicNetwork.Network == "udp" && d.xudp,
			Encryption: EncryptionNone, // PQ 是隧道层；VLESS framing 仍为 none
			Level:      d.level,
		}, d.key)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		// 支持更多的 XTLS 流控制类型
		switch d.flow {
		case XRV, FlowVisionReality, FlowVisionRealityTCP:
			if d.xudp {
				return vision.NewPacketConn(conn, d.key, magicNetwork.Network, addr)
			}
			return vision.NewConn(conn, d.key)
		case FlowOrigin, FlowOriginUDP443:
			// Origin 流控制：使用标准 XTLS 实现
			if d.xudp {
				return vision.NewPacketConn(conn, d.key, magicNetwork.Network, addr)
			}
			return vision.NewConn(conn, d.key)
		case FlowDirect, FlowDirectUDP443:
			// Direct 流控制：直接透传，无额外处理
			return conn, nil
		case FlowSplice, FlowSpliceUDP443:
			// Splice 流控制：零拷贝优化，使用标准连接
			return conn, nil
		}
		return conn, nil
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, magicNetwork.Network)
	}
}

// dialXHTTP 使用 XHTTP 传输建立连接，并套上 VLESS framing。
func (d *Dialer) dialXHTTP(ctx context.Context, magicNetwork netproxy.MagicNetwork, addr string) (netproxy.Conn, error) {
	mdata, err := protocol.ParseMetadata(addr)
	if err != nil {
		return nil, err
	}
	mdata.IsClient = d.metadata.IsClient

	if d.xhttpConfig != nil {
		cfg := d.xhttpConfig
		if cfg.Host == "" {
			cfg.Host = stripProxyAddressQuery(d.proxyAddress)
		}
		cfg.OnNfsPKeys = func(keys [][]byte) {
			if len(keys) == 0 {
				return
			}
			defaultNfsKeyCache.Set(d.proxyAddress, keys)
			_ = d.ensurePQE(keys)
		}
	}

	opts := &xhttp.DialerOptions{
		Underlay:   d.nextDialer,
		AlreadyTLS: underlayAlreadyTLS(d.nextDialer),
		Mark:       magicNetwork.Mark,
		Mptcp:      magicNetwork.Mptcp,
	}
	xhttpDialer, err := xhttp.NewXHTTPDialerWithOptions(d.xhttpConfig, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to create XHTTP dialer: %v", err)
	}

	// Always dial the proxy endpoint; VLESS metadata carries the target.
	dialAddr := stripProxyAddressQuery(d.proxyAddress)
	conn, err := xhttpDialer.DialContext(ctx, magicNetwork.Network, dialAddr)
	if err != nil {
		return nil, fmt.Errorf("XHTTP dial failed: %v", err)
	}

	if encryption.IsMLKEMEncryption(d.encryption) {
		conn, err = d.handshakePQE(conn)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("post-quantum encryption handshake failed: %v", err)
		}
	}

	conn, err = NewConn(conn, Metadata{
		Metadata:   vmess.Metadata{Metadata: mdata, Network: magicNetwork.Network},
		Flow:       d.flow,
		Mux:        magicNetwork.Network == "udp" && d.xudp,
		Encryption: EncryptionNone, // PQ 是隧道层；VLESS framing 仍为 none
		Level:      d.level,
	}, d.key)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func underlayAlreadyTLS(d netproxy.Dialer) bool {
	switch d.(type) {
	case *tlsTransport.Reality, *tlsTransport.Tls:
		return true
	default:
		return false
	}
}

func stripProxyAddressQuery(addr string) string {
	if i := strings.IndexByte(addr, '?'); i >= 0 {
		return addr[:i]
	}
	return addr
}

func (d *Dialer) UnwrapDialer() netproxy.Dialer {
	return d.nextDialer
}
