// Command server is a TLS server, so it links the TLS handshake.
package main

import (
	"crypto/tls"
	"os"
)

func main() {
	listener, err := tls.Listen("tcp", "localhost:0", &tls.Config{})
	if err != nil {
		os.Exit(1)
	}
	conn, err := listener.Accept()
	if err != nil {
		os.Exit(1)
	}
	conn.Read(make([]byte, 1))
	conn.Close()
}
