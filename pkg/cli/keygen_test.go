// Copyright 2026 Chainguard, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func readPEM(t *testing.T, path, wantType string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s: no PEM block", path)
	}
	if block.Type != wantType {
		t.Fatalf("%s: PEM type %q, want %q", path, block.Type, wantType)
	}
	return block.Bytes
}

func TestKeygenMLDSA(t *testing.T) {
	for keyType, params := range map[string]mldsa.Parameters{
		KeyTypeMLDSA44: mldsa.MLDSA44(),
		KeyTypeMLDSA65: mldsa.MLDSA65(),
		KeyTypeMLDSA87: mldsa.MLDSA87(),
	} {
		t.Run(keyType, func(t *testing.T) {
			keyPath := filepath.Join(t.TempDir(), "melange."+keyType)
			if err := KeygenTypeCmd(context.Background(), keyPath, keyType, 0); err != nil {
				t.Fatal(err)
			}

			fi, err := os.Stat(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			if perm := fi.Mode().Perm(); perm&0o077 != 0 {
				t.Errorf("private key mode %o is readable by others", perm)
			}

			priv, err := x509.ParsePKCS8PrivateKey(readPEM(t, keyPath, "PRIVATE KEY"))
			if err != nil {
				t.Fatal(err)
			}
			sk, ok := priv.(*mldsa.PrivateKey)
			if !ok {
				t.Fatalf("private key is %T, want *mldsa.PrivateKey", priv)
			}
			if got := sk.PublicKey().Parameters(); got != params {
				t.Errorf("parameters: got %s, want %s", got, params)
			}

			pub, err := x509.ParsePKIXPublicKey(readPEM(t, keyPath+".pub", "PUBLIC KEY"))
			if err != nil {
				t.Fatal(err)
			}
			if !sk.PublicKey().Equal(pub) {
				t.Error("public key does not match the private key")
			}
		})
	}
}

func TestKeygenUnknownType(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "melange.key")
	if err := KeygenTypeCmd(context.Background(), keyPath, "dsa", 0); err == nil {
		t.Fatal("expected an error for an unknown key type")
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Errorf("unknown key type wrote %s", keyPath)
	}
}
