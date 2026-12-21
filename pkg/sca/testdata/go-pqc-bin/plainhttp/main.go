// Command plainhttp serves plain HTTP and never TLS. The server of net/http
// still wraps each connection with crypto/tls.Client, to offer it to the
// HTTP/2 server unencrypted, so the linker keeps what makes a TLS connection.
package main

import (
	"net/http"
	"os"
)

func main() {
	if err := http.ListenAndServe("localhost:8080", nil); err != nil {
		os.Exit(1)
	}
}
