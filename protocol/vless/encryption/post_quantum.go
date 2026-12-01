package encryption

import (
	"fmt"

	"github.com/tearsful/outbound/netproxy"
)

// PostQuantumEncryption is the dialer-facing wrapper around ClientInstance.
type PostQuantumEncryption struct {
	client *ClientInstance
	mode   string
}

// NewPostQuantumEncryption creates and initializes a PQ encryption client.
func NewPostQuantumEncryption(encryptionMode string, nfsPKeys [][]byte, padding string) (*PostQuantumEncryption, error) {
	cfg, err := ParseClientEncryption(encryptionMode)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return nil, fmt.Errorf("encryption disabled")
	}

	// Prefer keys embedded in encryption= (Xray style); Extra/NfsPKeys are fallback.
	keys := cfg.NfsPKeys
	if len(keys) == 0 {
		keys = nfsPKeys
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("missing nfs public keys for %s", encryptionMode)
	}

	pad := padding
	if pad == "" {
		pad = cfg.Padding
	}

	client := &ClientInstance{}
	if err := client.Init(keys, cfg.XorMode, cfg.Seconds, pad); err != nil {
		return nil, err
	}
	return &PostQuantumEncryption{
		client: client,
		mode:   encryptionMode,
	}, nil
}

// Handshake runs the Xray-compatible PQ handshake and returns the encrypted conn.
func (pqe *PostQuantumEncryption) Handshake(conn netproxy.Conn) (netproxy.Conn, error) {
	if pqe == nil || pqe.client == nil {
		return nil, fmt.Errorf("uninitialized post-quantum encryption")
	}
	c, err := pqe.client.Handshake(conn)
	if err != nil {
		return nil, err
	}
	return c, nil
}
