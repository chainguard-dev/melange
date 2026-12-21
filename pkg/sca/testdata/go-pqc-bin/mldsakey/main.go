// Command mldsakey signs with the ML-DSA-65 key of a seed. It neither
// generates a key nor verifies.
package main

import (
	"crypto/mldsa"
	"encoding/hex"
	"os"
)

func main() {
	seed, err := hex.DecodeString(os.Args[1])
	if err != nil {
		os.Exit(1)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		os.Exit(1)
	}
	sig, err := key.Sign(nil, []byte("post-quantum"), nil)
	if err != nil {
		os.Exit(1)
	}
	os.Stdout.WriteString(hex.EncodeToString(sig) + "\n")
}
