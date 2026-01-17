// Error types for cryptographic operations
type Crypto.Error {
  DerivationFailed(String)
  InvalidAlgorithm(String)
  OperationFailed(String)
  EncodingError(String)
  InvalidInput(String)
  NotSupported(String)
  VerificationFailed
  InvalidKey(String)
  DecryptionFailed
}

// Hash algorithms supported by SubtleCrypto
type Crypto.HashAlgorithm {
  SHA256
  SHA384
  SHA512
  SHA1
}

// Symmetric encryption algorithms with key sizes
type Crypto.SymmetricAlgorithm {
  AesGcm256
  AesGcm128
  AesCbc256
  AesCbc128
  AesCtr256
  AesCtr128
}

// Asymmetric encryption and signing algorithms
type Crypto.AsymmetricAlgorithm {
  RsassaPkcs12048
  RsaOaep2048
  RsaOaep4096
  RsaPss2048
  RsaPss4096
  EcdsaP256
  EcdsaP384
  EcdsaP521
  EcdhP256
  EcdhP384
  EcdhP521
}

// Elliptic curve types for ECDSA and ECDH
type Crypto.Curve {
  P256
  P384
  P521
}

// Wrapped CryptoKey object
type Crypto.Key {
  PrivateKey(Object)
  PublicKey(Object)
  Symmetric(Object)
}

// Helper module for extracting raw key objects
module Crypto.Key.Internal {
  fun toObject (key : Crypto.Key) : Maybe(Object) {
    case key {
      Crypto.Key.PrivateKey(key) => Maybe.Just(key)
      Crypto.Key.Symmetric(key) => Maybe.Just(key)
      Crypto.Key.PublicKey(key) => Maybe.Just(key)
    }
  }

  fun symmetricToObject (key : Crypto.Key) : Maybe(Object) {
    if let Crypto.Key.Symmetric(key) = key {
      Maybe.Just(key)
    }
  }

  fun publicToObject (key : Crypto.Key) : Maybe(Object) {
    if let Crypto.Key.PublicKey(key) = key {
      Maybe.Just(key)
    }
  }

  fun privateToObject (key : Crypto.Key) : Maybe(Object) {
    if let Crypto.Key.PrivateKey(key) = key {
      Maybe.Just(key)
    }
  }
}

// Key pair containing public and private keys
type Crypto.KeyPair {
  privateKey : Crypto.Key,
  publicKey : Crypto.Key
}

// Key export/import formats
type Crypto.KeyFormat {
  Pkcs8
  Spki
  Jwk
  Raw
}

// Key usage permissions
type Crypto.KeyUsage {
  DeriveBits
  DeriveKey
  UnwrapKey
  WrapKey
  Encrypt
  Decrypt
  Verify
  Sign
}

// Encrypted data with IV (for AES-GCM)
type Crypto.EncryptedData {
  ciphertext : Array(Number),
  tag : Maybe(Array(Number)),
  algorithm : String,
  iv : Array(Number)
}

// Password-encrypted data with salt and iteration count
type Crypto.PasswordEncryptedData {
  ciphertext : Array(Number),
  salt : Array(Number),
  iterations : Number,
  algorithm : String,
  iv : Array(Number)
}

// Signature with algorithm information
type Crypto.Signature {
  signature : Array(Number),
  algorithm : String
}

// HMAC result
type Crypto.Hmac {
  digest : Array(Number),
  algorithm : String
}
