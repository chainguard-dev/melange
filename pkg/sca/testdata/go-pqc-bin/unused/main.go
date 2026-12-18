// Command unused imports net/http, and with it crypto/tls, crypto/hpke and
// crypto/x509, but connects to nothing: the linker drops what makes a TLS
// connection. It looks a method up by name, so the linker keeps the exported
// methods of the types that reach an interface, those of the ML-KEM keys of
// crypto/hpke among them.
package main

import (
	"net/http"
	"os"
	"reflect"
)

type status int

func (s status) Text() string { return http.StatusText(int(s)) }

func main() {
	method := reflect.ValueOf(status(http.StatusOK)).MethodByName(os.Args[1])
	if !method.IsValid() {
		os.Exit(1)
	}
	os.Stdout.WriteString(method.Call(nil)[0].String() + "\n")
}
