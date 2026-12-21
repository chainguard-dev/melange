// Command hpke encrypts with the ML-KEM-768 and X25519 hybrid KEM of
// crypto/hpke, and no TLS.
package main

import (
	"crypto/hpke"
	"os"
)

func main() {
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		os.Exit(1)
	}
	ciphertext, err := hpke.Seal(key.PublicKey(), hpke.HKDFSHA256(), hpke.AES256GCM(), nil, []byte("post-quantum"))
	if err != nil {
		os.Exit(1)
	}
	if _, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), nil, ciphertext); err != nil {
		os.Exit(1)
	}
}
