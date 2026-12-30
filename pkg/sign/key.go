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
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"chainguard.dev/apko/pkg/apk/signature"
)

// AlgorithmRSA256 names an RSA PKCS #1 v1.5 signature over the SHA-256
// digest of the signed data, as in ".SIGN.RSA256.<key>.pub".
const AlgorithmRSA256 = "RSA256"

// signingKey is a private key read from a PEM file, ready to sign APK
// control sections and indexes.
type signingKey struct {
	file       string
	passphrase string
	// mldsa is set for an ML-DSA key; otherwise the key is RSA and is
	// handled by signature.RSASignDigest, exactly as before ML-DSA support.
	mldsa *mldsa.PrivateKey
}

// loadSigningKey reads the PEM private key in keyFile. An unencrypted PKCS #8
// "PRIVATE KEY" holding an ML-DSA key gives an ML-DSA signer; anything else
// is left to the RSA signer, which reports its own errors. ML-DSA keys are
// not read with legacy RFC 1423 PEM encryption, which is insecure by design;
// the passphrase applies to RSA keys only.
func loadSigningKey(keyFile, passphrase string) (*signingKey, error) {
	k := &signingKey{file: keyFile, passphrase: passphrase}

	data, err := os.ReadFile(keyFile) // #nosec G304 - User-specified signing key
	if err != nil {
		return nil, fmt.Errorf("reading signing key %s: %w", keyFile, err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return k, nil
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		// Leave it to the RSA signer, which fails as it always has.
		return k, nil //nolint:nilerr
	}
	if mk, ok := key.(*mldsa.PrivateKey); ok {
		k.mldsa = mk
	}
	return k, nil
}

// algorithm returns the algorithm part of the signature file name:
// RSA256, ML-DSA-44, ML-DSA-65 or ML-DSA-87.
func (k *signingKey) algorithm() string {
	if k.mldsa != nil {
		return k.mldsa.PublicKey().Parameters().String()
	}
	return AlgorithmRSA256
}

// signatureName returns the name of the signature file in a signed APK or
// index, ".SIGN.<algorithm>.<key file name>.pub".
func (k *signingKey) signatureName() string {
	return fmt.Sprintf(".SIGN.%s.%s.pub", k.algorithm(), filepath.Base(k.file))
}

// sign signs data. RSA signs the SHA-256 digest of data. ML-DSA signs data
// itself as the message (pure ML-DSA, FIPS 204, with an empty context),
// using the default hedged, randomized signing.
func (k *signingKey) sign(data []byte) ([]byte, error) {
	if k.mldsa != nil {
		sig, err := k.mldsa.Sign(rand.Reader, data, &mldsa.Options{})
		if err != nil {
			return nil, fmt.Errorf("signing with %s: %w", k.algorithm(), err)
		}
		return sig, nil
	}

	digest, err := HashData(data, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	return signature.RSASignDigest(digest, crypto.SHA256, k.file, k.passphrase)
}
