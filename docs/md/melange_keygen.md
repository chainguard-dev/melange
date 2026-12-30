---
title: "melange keygen"
slug: melange_keygen
url: /docs/md/melange_keygen.md
draft: false
images: []
type: "article"
toc: true
---
## melange keygen

Generate a key for package signing

### Synopsis

Generate a key for package signing.

The default is a 4096-bit RSA key, which signs packages and indexes with a
.SIGN.RSA256 signature. --type ml-dsa-44, ml-dsa-65 or ml-dsa-87 generates an
ML-DSA (FIPS 204) key instead, written as PKCS #8, which signs with a
.SIGN.ML-DSA-44, .SIGN.ML-DSA-65 or .SIGN.ML-DSA-87 signature.

```
melange keygen [flags]
```

### Examples

```
  melange keygen [key.rsa]
  melange keygen --type ml-dsa-65 [key.ml-dsa-65]
```

### Options

```
  -h, --help[=true|false]   help for keygen
      --key-size int        the size of the prime to calculate (in bits), for RSA keys (default 4096)
      --type string         the type of key to generate: rsa, ml-dsa-44, ml-dsa-65 or ml-dsa-87 (default "rsa")
```

### Options inherited from parent commands

```
      --log-level string   log level (e.g. debug, info, warn, error) (default "INFO")
```

### SEE ALSO

* [melange](/docs/md/melange.md)	 - 

