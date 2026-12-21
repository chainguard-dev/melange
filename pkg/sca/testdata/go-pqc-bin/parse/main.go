// Command parse reads a certificate and a PKCS #8 private key. crypto/x509
// makes a crypto/mldsa key if that is what it finds, but nothing signs or
// verifies with it.
package main

import (
	"crypto/x509"
	"os"
)

func main() {
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		os.Exit(1)
	}
	if _, err := x509.ParseCertificate(data); err == nil {
		os.Stdout.WriteString("certificate\n")
	}
	if _, err := x509.ParsePKCS8PrivateKey(data); err == nil {
		os.Stdout.WriteString("private key\n")
	}
}
