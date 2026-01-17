/*
This module provides simple functions for common cryptographic operations
using the most secure available algorithms by default.
*/
module Crypto {
  /*
  Decrypt a password-encrypted string.

    case await Crypto.decrypt(encrypted, "my-password") {
      Err(error) => dbg "Decryption failed"
      Ok(plaintext) => dbg plaintext
    }
  */
  fun decrypt (
    encrypted : Crypto.PasswordEncryptedData,
    password : String
  ) : Promise(Result(Crypto.Error, String)) {
    Crypto.Encrypt.decryptStringWithPassword(encrypted, password)
  }

  /*
  Decrypt password-encrypted bytes.

    case await Crypto.decryptBytes(encrypted, "password") {
      Err(error) => dbg "Decryption failed"
      Ok(data) => dbg data
    }
  */
  fun decryptBytes (
    encrypted : Crypto.PasswordEncryptedData,
    password : String
  ) : Promise(Result(Crypto.Error, Array(Number))) {
    Crypto.Encrypt.decryptWithPassword(encrypted, password)
  }

  /*
  Decrypt with a symmetric key.

    case await Crypto.decryptWithKey(encrypted, key) {
      Err(error) => dbg "Decryption failed"
      Ok(plaintext) => dbg plaintext
    }
  */
  fun decryptWithKey (
    encrypted : Crypto.EncryptedData,
    key : Crypto.Key
  ) : Promise(Result(Crypto.Error, String)) {
    Crypto.Encrypt.decryptStringWithKey(encrypted, key)
  }

  /*
  Decrypt with a private key (RSA-OAEP).

    case await Crypto.decryptWithPrivateKey(ciphertext, privateKey) {
      Err(error) => dbg "Decryption failed"
      Ok(plaintext) => dbg plaintext
    }
  */
  fun decryptWithPrivateKey (
    ciphertext : Array(Number),
    privateKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, String)) {
    Crypto.Encrypt.decryptStringWithPrivateKey(ciphertext, privateKey)
  }

  /*
  Derive a key from a password (useful for encryption with a password).

    {
      let salt =
        Crypto.randomBytes(16)

      case await Crypto.deriveKey("password123", salt) {
        Err(error) => dbg "Derivation failed"
        Ok(key) => dbg "Key derived"
      }
    }
  */
  fun deriveKey (
    password : String,
    salt : Array(Number)
  ) : Promise(Result(Crypto.Error, Crypto.Key)) {
    Crypto.Derive.fromPassword(password, salt)
  }

  /*
  Derive a shared secret using ECDH.

    case await Crypto.deriveSharedKey(privateKey, publicKey) {
      Ok(sharedSecret) => dbg "Shared secret derived"
      Err(error) => dbg "Derivation failed"
    }
  */
  fun deriveSharedKey (
    privateKey : Crypto.Key,
    publicKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.Key)) {
    Crypto.Derive.ecdh(privateKey, publicKey)
  }

  /*
  Encrypt a string with a password using PBKDF2 + AES-256-GCM. This is the
  simplest way to encrypt data when you have a password.

    case await Crypto.encrypt("secret message", "my-password") {
      Ok(encrypted) => dbg "Encrypted successfully"
      Err(error) => dbg "Encryption failed"
    }
  */
  fun encrypt (
    plaintext : String,
    password : String
  ) : Promise(Result(Crypto.Error, Crypto.PasswordEncryptedData)) {
    Crypto.Encrypt.stringWithPassword(plaintext, password)
  }

  /*
  Encrypt bytes with a password.

    {
      let data =
        [1, 2, 3, 4, 5]

      case await Crypto.encryptBytes(data, "password") {
        Ok(encrypted) => dbg "Encrypted successfully"
        Err(error) => dbg "Encryption failed"
      }
    }
  */
  fun encryptBytes (
    data : Array(Number),
    password : String
  ) : Promise(Result(Crypto.Error, Crypto.PasswordEncryptedData)) {
    Crypto.Encrypt.withPassword(data, password)
  }

  /*
  Encrypt a string with a symmetric key.

    case await Crypto.encryptWithKey("secret", key) {
      Err(error) => dbg "Encryption failed"
      Ok(encrypted) => dbg "Encrypted"
    }
  */
  fun encryptWithKey (
    plaintext : String,
    key : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.EncryptedData)) {
    Crypto.Encrypt.stringWithKey(plaintext, key)
  }

  /*
  Encrypt a string with a public key (RSA-OAEP).

    case await Crypto.encryptWithPublicKey("secret", publicKey) {
      Err(error) => dbg "Encryption failed"
      Ok(ciphertext) => dbg "Encrypted"
    }
  */
  fun encryptWithPublicKey (
    plaintext : String,
    publicKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Array(Number))) {
    Crypto.Encrypt.stringWithPublicKey(plaintext, publicKey)
  }

  /*
  Convert base64 string to bytes.

    case Crypto.fromBase64("SGVsbG8=") {
      Err(error) => dbg "Invalid base64"
      Ok(bytes) => dbg bytes
    }
  */
  fun fromBase64 (base64 : String) : Result(Crypto.Error, Array(Number)) {
    Crypto.Encoding.fromBase64(base64)
  }

  /*
  Convert hex string to bytes.

    case Crypto.fromHex("ff0080") {
      Ok(bytes) => dbg bytes)  // [255, 0, 128
      Err(error) => dbg "Invalid hex"
    }
  */
  fun fromHex (hex : String) : Result(Crypto.Error, Array(Number)) {
    Crypto.Encoding.fromHex(hex)
  }

  /*
  Generate an RSA-2048 key pair for encryption.

    case await Crypto.generateEncryptionKeyPair {
      Err(error) => dbg "Failed to generate key pair"
      Ok(keyPair) => dbg "Key pair generated"
    }
  */
  fun generateEncryptionKeyPair : Promise(Result(Crypto.Error, Crypto.KeyPair)) {
    Crypto.Key.generateRsaEncryption2048()
  }

  /*
  Generate a new AES-256-GCM symmetric key.

    case await Crypto.generateKey {
      Err(error) => dbg "Failed to generate key"
      Ok(key) => dbg "Key generated"
    }
  */
  fun generateKey : Promise(Result(Crypto.Error, Crypto.Key)) {
    Crypto.Key.generateAesGcm()
  }

  /*
  Generate an ECDH P-256 key pair for key agreement.

    case await Crypto.generateKeyAgreementKeyPair {
      Err(error) => dbg "Failed to generate key pair"
      Ok(keyPair) => dbg "Key pair generated"
    }
  */
  fun generateKeyAgreementKeyPair : Promise(
    Result(Crypto.Error, Crypto.KeyPair)) {
    Crypto.Key.generateEcdhP256()
  }

  /*
  Generate an ECDSA P-256 key pair for signing.

    case await Crypto.generateSigningKeyPair {
      Err(error) => dbg "Failed to generate key pair"
      Ok(keyPair) => dbg "Key pair generated"
    }
  */
  fun generateSigningKeyPair : Promise(Result(Crypto.Error, Crypto.KeyPair)) {
    Crypto.Key.generateEcdsaP256()
  }

  /*
  Hash a string using SHA-256 (default) and return hex string.

    case await Crypto.hash("hello world") {
      Err(error) => dbg "Hashing failed"
      Ok(hash) => dbg hash
    }
  */
  fun hash (
    data : String,
    algorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, String)) {
    Crypto.Hash.digestStringHex(data, algorithm)
  }

  /*
  Hash bytes using SHA-256 and return hex string.

    case await Crypto.hashBytes([72, 101, 108, 108, 111]) {
      Err(error) => dbg "Hashing failed"
      Ok(hash) => dbg hash
    }
  */
  fun hashBytes (
    data : Array(Number),
    algorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, String)) {
    Crypto.Hash.digestHex(data, algorithm)
  }

  /*
  Compute HMAC of a string (SHA-256).

    case await Crypto.hmac("data", [1, 2, 3, 4]) {
      Err(error) => dbg "HMAC failed"
      Ok(mac) => dbg mac
    }
  */
  fun hmac (
    data : String,
    key : Array(Number),
    algorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, String)) {
    Crypto.Hash.hmacStringHex(data, key, algorithm)
  }

  /*
  Generate cryptographically secure random bytes.

    dbg Crypto.randomBytes(16)
  */
  fun randomBytes (length : Number) : Array(Number) {
    Crypto.Random.bytes(length)
  }

  /*
  Generate random hex string.

    dbg Crypto.randomHex(16)
  */
  fun randomHex (byteLength : Number) : String {
    Crypto.Random.hex(byteLength)
  }

  /*
  Generate a random UUID v4.

    dbg Crypto.randomUUID()
  */
  fun randomUUID : String {
    Crypto.Random.uuid()
  }

  /*
  Sign a string with a private key.

    case await Crypto.sign("data to sign", privateKey) {
      Err(error) => dbg "Signing failed"
      Ok(signature) => dbg "Signed"
    }
  */
  fun sign (
    data : String,
    privateKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.Signature)) {
    Crypto.Sign.signString(data, privateKey)
  }

  /*
  Sign bytes with a private key.

    case await Crypto.signBytes([1, 2, 3], privateKey) {
      Err(error) => dbg "Signing failed"
      Ok(signature) => dbg "Signed"
    }
  */
  fun signBytes (
    data : Array(Number),
    privateKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.Signature)) {
    Crypto.Sign.sign(data, privateKey)
  }

  /*
  Convert bytes to base64 string.

    Crypto.toBase64([72, 101, 108, 108, 111])
    // Returns: "SGVsbG8="
  */
  fun toBase64 (bytes : Array(Number)) : String {
    Crypto.Encoding.toBase64(bytes)
  }

  /*
  Convert bytes to hex string.

    Crypto.toHex([255, 0, 128])
    // Returns: "ff0080"
  */
  fun toHex (bytes : Array(Number)) : String {
    Crypto.Encoding.toHex(bytes)
  }

  /*
  Verify a signature on a string.

    case await Crypto.verify("data to sign", signature, publicKey) {
      Ok(valid) => dbg valid ? "Valid" : "Invalid"
      Err(error) => dbg "Verification failed"
    }
  */
  fun verify (
    data : String,
    signature : Crypto.Signature,
    publicKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Bool)) {
    Crypto.Sign.verifyString(data, signature, publicKey)
  }

  /*
  Verify a signature on bytes.

    case await Crypto.verifyBytes([1, 2, 3], signature, publicKey) {
      Ok(valid) => dbg valid ? "Valid" : "Invalid"
      Err(error) => dbg "Verification failed"
    }
  */
  fun verifyBytes (
    data : Array(Number),
    signature : Crypto.Signature,
    publicKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Bool)) {
    Crypto.Sign.verify(data, signature, publicKey)
  }
}
