// Command mlkem runs ML-KEM with crypto/mlkem, and no TLS.
package main

import (
	"bytes"
	"crypto/mlkem"
	"os"
)

func main() {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		os.Exit(1)
	}
	sharedKey, ciphertext := dk.EncapsulationKey().Encapsulate()
	got, err := dk.Decapsulate(ciphertext)
	if err != nil || !bytes.Equal(got, sharedKey) {
		os.Exit(1)
	}
}
