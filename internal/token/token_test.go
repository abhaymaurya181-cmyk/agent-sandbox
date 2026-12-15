package token

import "testing"

func TestMintVerify(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	a := Mint(key, "fix-login-bug")
	if !Verify(key, "fix-login-bug", a) {
		t.Fatal("own token rejected")
	}
	if Verify(key, "add-payments", a) {
		t.Fatal("token from one sandbox accepted for another")
	}
	if Verify([]byte("ffffffffffffffffffffffffffffffff"), "fix-login-bug", a) {
		t.Fatal("token accepted under a different key")
	}
	if Verify(key, "", "") {
		t.Fatal("empty token accepted")
	}
}
