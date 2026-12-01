package encryption

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// ClientEncryption holds a parsed VLESS client encryption= parameter.
type ClientEncryption struct {
	Raw      string
	Enabled  bool
	XorMode  uint32
	Seconds  uint32
	Padding  string
	NfsPKeys [][]byte
}

// ParseClientEncryption parses Xray-style
// mlkem768x25519plus.(native|xorpub|random).(0rtt|1rtt)[.<padding>]*.<keys...>
func ParseClientEncryption(raw string) (*ClientEncryption, error) {
	raw = strings.TrimSpace(raw)
	out := &ClientEncryption{Raw: raw}
	if raw == "" || raw == "none" {
		return out, nil
	}

	s := strings.Split(raw, ".")
	// 允许暂无密钥（密钥可来自 Extra/NfsPKeys）；完整形态至少 4 段
	if len(s) < 3 || s[0] != "mlkem768x25519plus" {
		return nil, fmt.Errorf("unsupported encryption: %s", raw)
	}
	switch s[1] {
	case "native":
	case "xorpub":
		out.XorMode = 1
	case "random":
		out.XorMode = 2
	default:
		return nil, fmt.Errorf("unsupported encryption xor mode: %s", s[1])
	}
	switch s[2] {
	case "1rtt":
	case "0rtt":
		out.Seconds = 1
	default:
		return nil, fmt.Errorf("unsupported encryption rtt mode: %s", s[2])
	}

	// Strip "mlkem768x25519plus." + mode + "." + rtt[+ "."]
	prefix := "mlkem768x25519plus." + s[1] + "." + s[2]
	rest := strings.TrimPrefix(raw, prefix)
	rest = strings.TrimPrefix(rest, ".")
	pad, keys, err := ParseEncryptionTrailing(rest)
	if err != nil {
		return nil, err
	}
	out.Padding = pad
	out.NfsPKeys = keys
	out.Enabled = true
	return out, nil
}

// ParseNfsPKeysDotBase64 parses Xray-style "."-separated base64url NFS keys.
func ParseNfsPKeysDotBase64(csv string) ([][]byte, error) {
	_, keys, err := ParseEncryptionTrailing(csv)
	return keys, err
}

// ParseEncryptionTrailing parses the trailing segment after 0rtt/1rtt:
// optional padding params (segments < 20 chars) then NFS public keys.
func ParseEncryptionTrailing(rest string) (padding string, keys [][]byte, err error) {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "", nil, nil
	}
	parts := strings.Split(rest, ".")
	padLen := 0
	for _, r := range parts {
		if len(r) < 20 {
			padLen += len(r) + 1
			continue
		}
		break
	}
	body := rest
	if padLen > 0 {
		if padLen-1 > len(rest) {
			return "", nil, fmt.Errorf("invalid encryption padding")
		}
		padding = rest[:padLen-1]
		body = rest[padLen:]
	}
	if body == "" {
		return padding, nil, nil
	}
	for _, p := range strings.Split(body, ".") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		b, derr := decodeKey(p)
		if derr != nil {
			return "", nil, derr
		}
		if len(b) != 32 && len(b) != 1184 {
			return "", nil, fmt.Errorf("unsupported nfs key length: %d", len(b))
		}
		keys = append(keys, b)
	}
	return padding, keys, nil
}

func decodeKey(p string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(p)
	if err == nil {
		return b, nil
	}
	if b2, err2 := base64.URLEncoding.DecodeString(p); err2 == nil {
		return b2, nil
	}
	if b2, err2 := base64.StdEncoding.DecodeString(p); err2 == nil {
		return b2, nil
	}
	return nil, err
}

// IsMLKEMEncryption reports whether encryption enables the PQ tunnel.
func IsMLKEMEncryption(raw string) bool {
	return strings.HasPrefix(strings.TrimSpace(raw), "mlkem768x25519plus.")
}
