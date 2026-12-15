// Package token mints and verifies per-sandbox gate tokens.
//
// A token is HMAC-SHA256(key, sandboxName). The operator and the gate share the
// key, so the gate needs no token database and a token from sandbox A can never
// be used to act as sandbox B.
package token

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// Mint returns the token for a sandbox.
func Mint(key []byte, sandbox string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(sandbox))
	return hex.EncodeToString(m.Sum(nil))
}

// Verify reports whether tok is the token for sandbox, in constant time.
func Verify(key []byte, sandbox, tok string) bool {
	if sandbox == "" || tok == "" {
		return false
	}
	return hmac.Equal([]byte(Mint(key, sandbox)), []byte(tok))
}

// LoadKey reads a key file and rejects keys that are too short to be safe.
func LoadKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k := []byte(strings.TrimSpace(string(b)))
	if len(k) < 32 {
		return nil, fmt.Errorf("token key in %s is %d bytes, need at least 32", path, len(k))
	}
	return k, nil
}
