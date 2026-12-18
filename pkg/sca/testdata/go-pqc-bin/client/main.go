// Command client is a TLS client, so it links the TLS handshake.
package main

import (
	"crypto/tls"
	"os"
)

func main() {
	conn, err := tls.Dial("tcp", "localhost:443", nil)
	if err != nil {
		os.Exit(1)
	}
	conn.Close()
}
