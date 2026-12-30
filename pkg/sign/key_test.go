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

package sign

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"testing"

	"chainguard.dev/apko/pkg/apk/signature"
)

var mldsaParams = []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}

// writeMLDSAKey writes a new ML-DSA private key, PKCS #8 in PEM, to dir.
func writeMLDSAKey(t *testing.T, dir string, params mldsa.Parameters) (string, *mldsa.PublicKey) {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "test-"+params.String()+".pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, key.PublicKey()
}

func TestAPKMLDSA(t *testing.T) {
	ctx := context.Background()
	for _, params := range mldsaParams {
		t.Run(params.String(), func(t *testing.T) {
			tmpDir := t.TempDir()
			keyPath, pub := writeMLDSAKey(t, tmpDir, params)

			apkPath := filepath.Join(tmpDir, "out.apk")
			if err := CopyFile(testAPK, apkPath); err != nil {
				t.Fatal(err)
			}
			if err := APK(ctx, apkPath, keyPath); err != nil {
				t.Fatal(err)
			}

			controlData, sigName, sig, err := parseAPK(ctx, apkPath)
			if err != nil {
				t.Fatal(err)
			}
			if want := ".SIGN." + params.String() + "." + filepath.Base(keyPath) + ".pub"; sigName != want {
				t.Errorf("signature name: got %s, want %s", sigName, want)
			}
			if len(sig) != params.SignatureSize() {
				t.Errorf("signature size: got %d, want %d", len(sig), params.SignatureSize())
			}
			if err := mldsa.Verify(pub, controlData, sig, &mldsa.Options{}); err != nil {
				t.Errorf("verifying signature over the control section: %v", err)
			}

			// Re-signing replaces the signature with a new hedged one, which
			// still verifies.
			if err := APK(ctx, apkPath, keyPath); err != nil {
				t.Fatal(err)
			}
			controlData2, _, sig2, err := parseAPK(ctx, apkPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(controlData, controlData2) {
				t.Error("re-signing changed the control section")
			}
			if err := mldsa.Verify(pub, controlData2, sig2, &mldsa.Options{}); err != nil {
				t.Errorf("verifying the replaced signature: %v", err)
			}
		})
	}
}

// writeUnsignedIndex writes a minimal unsigned APKINDEX.tar.gz and returns
// its bytes.
func writeUnsignedIndex(t *testing.T, path string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	body := []byte("P:hello\nV:1.0-r0\n\n")
	if err := tw.WriteHeader(&tar.Header{Name: "APKINDEX", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// readIndexSignature returns the name and contents of the signature in a
// signed index whose unsigned bytes are indexData.
func readIndexSignature(t *testing.T, path string, indexData []byte) (string, []byte) {
	t.Helper()
	signed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(signed, indexData) {
		t.Fatal("signed index does not end with the unsigned index")
	}
	gr, err := gzip.NewReader(bytes.NewReader(signed[:len(signed)-len(indexData)]))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gr)
	hdr, err := tr.Next()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := io.ReadAll(tr)
	if err != nil {
		t.Fatal(err)
	}
	return hdr.Name, sig
}

func TestSignIndexMLDSA(t *testing.T) {
	ctx := context.Background()
	for _, params := range mldsaParams {
		t.Run(params.String(), func(t *testing.T) {
			tmpDir := t.TempDir()
			keyPath, pub := writeMLDSAKey(t, tmpDir, params)
			indexPath := filepath.Join(tmpDir, "APKINDEX.tar.gz")
			indexData := writeUnsignedIndex(t, indexPath)

			if err := SignIndex(ctx, keyPath, indexPath); err != nil {
				t.Fatal(err)
			}
			name, sig := readIndexSignature(t, indexPath, indexData)
			if want := ".SIGN." + params.String() + "." + filepath.Base(keyPath) + ".pub"; name != want {
				t.Errorf("signature name: got %s, want %s", name, want)
			}
			if err := mldsa.Verify(pub, indexData, sig, &mldsa.Options{}); err != nil {
				t.Errorf("verifying signature over the index: %v", err)
			}

			// An index signed with ML-DSA counts as signed.
			signed, err := os.ReadFile(indexPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := SignIndex(ctx, keyPath, indexPath); err != nil {
				t.Fatal(err)
			}
			again, err := os.ReadFile(indexPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(signed, again) {
				t.Error("signing an ML-DSA signed index changed it")
			}
		})
	}
}

func TestSignIndexRSA(t *testing.T) {
	tmpDir := t.TempDir()
	indexPath := filepath.Join(tmpDir, "APKINDEX.tar.gz")
	indexData := writeUnsignedIndex(t, indexPath)

	if err := SignIndex(context.Background(), "testdata/"+testPrivKey, indexPath); err != nil {
		t.Fatal(err)
	}
	name, sig := readIndexSignature(t, indexPath, indexData)
	if want := ".SIGN.RSA256." + testPubkey; name != want {
		t.Errorf("signature name: got %s, want %s", name, want)
	}
	digest, err := HashData(indexData, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	pubKey, err := os.ReadFile("testdata/" + testPubkey)
	if err != nil {
		t.Fatal(err)
	}
	if err := signature.RSAVerifyDigest(digest, crypto.SHA256, sig, pubKey); err != nil {
		t.Fatal(err)
	}
}
