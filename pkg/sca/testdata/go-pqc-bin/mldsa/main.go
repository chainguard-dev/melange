// Command mldsa signs and verifies with crypto/mldsa, and no TLS.
package main

import (
	"crypto/mldsa"
	"os"
)

func main() {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		os.Exit(1)
	}
	msg := []byte("post-quantum")
	sig, err := key.Sign(nil, msg, nil)
	if err != nil {
		os.Exit(1)
	}
	if err := mldsa.Verify(key.PublicKey(), msg, sig, nil); err != nil {
		os.Exit(1)
	}
}
