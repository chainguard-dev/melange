// Command quic starts the TLS handshake of a QUIC client, so it links it.
package main

import (
	"context"
	"crypto/tls"
	"os"
)

func main() {
	conn := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{}})
	if err := conn.Start(context.Background()); err != nil {
		os.Exit(1)
	}
	conn.Close()
}
