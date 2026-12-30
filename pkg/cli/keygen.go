// Copyright 2022 Chainguard, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/chainguard-dev/clog"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"
)

type KeygenContext struct {
	KeyName string
	BitSize int
}

func (kc *KeygenContext) GenerateKeypair() (*rsa.PrivateKey, *rsa.PublicKey, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, kc.BitSize)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to generate RSA private key: %w", err)
	}

	publicKey := &privateKey.PublicKey
	return privateKey, publicKey, nil
}

// Key types that KeygenTypeCmd can generate.
const (
	KeyTypeRSA      = "rsa"
	KeyTypeMLDSA44  = "ml-dsa-44"
	KeyTypeMLDSA65  = "ml-dsa-65"
	KeyTypeMLDSA87  = "ml-dsa-87"
	defaultKeyName  = "melange.rsa"
	defaultRSABits  = 4096
	privateKeyPerms = 0o600
)

var mldsaKeyTypes = map[string]func() mldsa.Parameters{
	KeyTypeMLDSA44: mldsa.MLDSA44,
	KeyTypeMLDSA65: mldsa.MLDSA65,
	KeyTypeMLDSA87: mldsa.MLDSA87,
}

func keygen() *cobra.Command {
	var keySize int
	var keyType string
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate a key for package signing",
		Long: `Generate a key for package signing.

The default is a 4096-bit RSA key, which signs packages and indexes with a
.SIGN.RSA256 signature. --type ml-dsa-44, ml-dsa-65 or ml-dsa-87 generates an
ML-DSA (FIPS 204) key instead, written as PKCS #8, which signs with a
.SIGN.ML-DSA-44, .SIGN.ML-DSA-65 or .SIGN.ML-DSA-87 signature.`,
		Example: `  melange keygen [key.rsa]
  melange keygen --type ml-dsa-65 [key.ml-dsa-65]`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if keyType != KeyTypeRSA && cmd.Flags().Changed("key-size") {
				return fmt.Errorf("--key-size applies only to --type %s", KeyTypeRSA)
			}
			name := defaultKeyName
			if keyType != KeyTypeRSA {
				name = "melange." + keyType
			}
			if len(args) > 0 {
				name = args[0]
			}
			return KeygenTypeCmd(cmd.Context(), name, keyType, keySize)
		},
	}
	cmd.Flags().IntVar(&keySize, "key-size", defaultRSABits, "the size of the prime to calculate (in bits), for RSA keys")
	cmd.Flags().StringVar(&keyType, "type", KeyTypeRSA, "the type of key to generate: rsa, ml-dsa-44, ml-dsa-65 or ml-dsa-87")
	return cmd
}

// KeygenCmd generates an RSA key pair of bitSize bits.
func KeygenCmd(ctx context.Context, keyName string, bitSize int) error {
	return KeygenTypeCmd(ctx, keyName, KeyTypeRSA, bitSize)
}

// KeygenTypeCmd generates a key pair of keyType, one of KeyTypeRSA,
// KeyTypeMLDSA44, KeyTypeMLDSA65 or KeyTypeMLDSA87, writing the private key
// to keyName and the public key to keyName.pub. bitSize applies to RSA only.
func KeygenTypeCmd(ctx context.Context, keyName, keyType string, bitSize int) error {
	if keyType == KeyTypeRSA {
		return keygenRSA(ctx, keyName, bitSize)
	}
	params, ok := mldsaKeyTypes[keyType]
	if !ok {
		return fmt.Errorf("unknown key type %q: want %s, %s, %s or %s", keyType, KeyTypeRSA, KeyTypeMLDSA44, KeyTypeMLDSA65, KeyTypeMLDSA87)
	}
	return keygenMLDSA(ctx, keyName, params())
}

func keygenMLDSA(ctx context.Context, keyName string, params mldsa.Parameters) error {
	log := clog.FromContext(ctx)

	log.Infof("generating %s keypair", params)

	privkey, err := mldsa.GenerateKey(params)
	if err != nil {
		return fmt.Errorf("unable to generate %s private key: %w", params, err)
	}

	privateKeyData, err := x509.MarshalPKCS8PrivateKey(privkey)
	if err != nil {
		return fmt.Errorf("unable to encode %s private key: %w", params, err)
	}
	publicKeyData, err := x509.MarshalPKIXPublicKey(privkey.PublicKey())
	if err != nil {
		return fmt.Errorf("unable to encode %s public key: %w", params, err)
	}

	if err := writePEM(keyName, privateKeyPerms, &pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyData}); err != nil {
		return fmt.Errorf("unable to write private key: %w", err)
	}
	log.Infof("wrote private key to %s", keyName)

	pubName := keyName + ".pub"
	if err := writePEM(pubName, 0o644, &pem.Block{Type: "PUBLIC KEY", Bytes: publicKeyData}); err != nil {
		return fmt.Errorf("unable to write public key: %w", err)
	}
	log.Infof("wrote public key to %s", pubName)

	return nil
}

func writePEM(name string, perm os.FileMode, block *pem.Block) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm) // #nosec G304 - User-specified key file
	if err != nil {
		return err
	}
	if err := pem.Encode(f, block); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func keygenRSA(ctx context.Context, keyName string, bitSize int) error {
	log := clog.FromContext(ctx)

	if bitSize < 2048 {
		return errors.New("key size is less than 2048 bits, this is not considered safe")
	}

	kc := &KeygenContext{
		KeyName: keyName,
		BitSize: bitSize,
	}

	log.Infof("generating keypair with a %d bit prime, please wait...", kc.BitSize)

	privkey, pubkey, err := kc.GenerateKeypair()
	if err != nil {
		return err
	}

	privateKeyData := x509.MarshalPKCS1PrivateKey(privkey)
	privateKeyBlock := pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privateKeyData,
	}
	privatePem, err := os.Create(kc.KeyName)
	if err != nil {
		return fmt.Errorf("unable to open private key for writing: %w", err)
	}
	defer privatePem.Close()

	if err := pem.Encode(privatePem, &privateKeyBlock); err != nil {
		return fmt.Errorf("unable to encode private key: %w", err)
	}

	log.Infof("wrote private key to %s", privatePem.Name())

	publicKeyData, err := x509.MarshalPKIXPublicKey(pubkey)
	if err != nil {
		return fmt.Errorf("unable to calculate public key: %w", err)
	}
	publicKeyBlock := pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyData,
	}
	publicPem, err := os.Create(fmt.Sprintf("%s.pub", kc.KeyName))
	if err != nil {
		return fmt.Errorf("unable to open public key for writing: %w", err)
	}
	defer publicPem.Close()

	if err := pem.Encode(publicPem, &publicKeyBlock); err != nil {
		return fmt.Errorf("unable to encode public key: %w", err)
	}

	log.Infof("wrote public key to %s", publicPem.Name())

	return nil
}
