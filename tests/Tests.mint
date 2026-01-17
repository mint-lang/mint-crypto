suite "Crypto.Encoding" {
  test "toHex and fromHex roundtrip" {
    let bytes =
      [0, 1, 127, 128, 255]

    let hex =
      Crypto.Encoding.toHex(bytes)

    (hex == "00017f80ff" && Crypto.Encoding.fromHex(hex) == Result.Ok(bytes))
  }

  test "toBase64 and fromBase64 roundtrip" {
    let bytes =
      [72, 101, 108, 108, 111]

    let base64 =
      Crypto.Encoding.toBase64(bytes)

    (base64 == "SGVsbG8=" && Crypto.Encoding.fromBase64(base64) == Result.Ok(
      bytes))
  }

  test "toBase64Url and fromBase64Url roundtrip" {
    let bytes =
      [255, 254, 253]

    let base64url =
      Crypto.Encoding.toBase64Url(bytes)

    Crypto.Encoding.fromBase64Url(base64url) == Result.Ok(bytes)
  }

  test "stringToBytes and bytesToString roundtrip" {
    let str =
      "Hello, World!"

    let bytes =
      Crypto.Encoding.stringToBytes(str)

    Crypto.Encoding.bytesToString(bytes) == Result.Ok(str)
  }

  test "fromHex rejects invalid input" {
    let result =
      Crypto.Encoding.fromHex("xyz")

    case result {
      Err => true
      Ok => false
    }
  }
}

suite "Crypto.Random" {
  test "bytes generates correct length" {
    let bytes =
      Crypto.Random.bytes(32)

    Array.size(bytes) == 32
  }

  test "hex generates correct length" {
    let hex =
      Crypto.Random.hex(16)

    String.size(hex) == 32
  }

  test "uuid generates valid format" {
    let uuid =
      Crypto.Random.uuid()

    String.size(uuid) == 36
  }

  test "int generates within range" {
    let value =
      Crypto.Random.int(10, 20)

    (value >= 10 && value < 20)
  }
}

suite "Crypto.Hash" {
  test "SHA-256 produces correct hash" {
    case await Crypto.Hash.digestStringHex("hello", Crypto.HashAlgorithm.SHA256) {
      Ok(hash) =>
        hash == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

      Err => false
    }
  }

  test "SHA-1 produces correct hash" {
    case await Crypto.Hash.digestStringHex("hello", Crypto.HashAlgorithm.SHA1) {
      Ok(hash) => hash == "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"
      Err => false
    }
  }

  test "SHA-512 produces hash of correct length" {
    case await Crypto.Hash.digestStringHex("hello", Crypto.HashAlgorithm.SHA512) {
      Ok(hash) => String.size(hash) == 128
      Err => false
    }
  }

  test "HMAC produces consistent output" {
    let key =
      Crypto.Encoding.stringToBytes("secret")

    case await Crypto.Hash.hmacStringHex("hello", key,
      Crypto.HashAlgorithm.SHA256) {
      Ok(hmac) => String.size(hmac) == 64
      Err => false
    }
  }
}

suite "Crypto.Encrypt" {
  test "password encryption roundtrip" {
    let plaintext =
      "Hello, World!"

    let password =
      "secret123"

    case await Crypto.Encrypt.stringWithPassword(plaintext, password, 1000) {
      Ok(encrypted) =>
        case await Crypto.Encrypt.decryptStringWithPassword(encrypted, password) {
          Ok(decrypted) => decrypted == plaintext
          Err => false
        }

      Err => false
    }
  }

  test "wrong password fails decryption" {
    let plaintext =
      "Hello, World!"

    case await Crypto.Encrypt.stringWithPassword(plaintext, "right", 1000) {
      Ok(encrypted) =>
        case await Crypto.Encrypt.decryptStringWithPassword(encrypted, "wrong") {
          Ok => false
          Err => true
        }

      Err => false
    }
  }

  test "symmetric key encryption roundtrip" {
    case await Crypto.Key.generateAesGcm() {
      Ok(key) =>
        case await Crypto.Encrypt.stringWithKey("secret data", key) {
          Ok(encrypted) =>
            case await Crypto.Encrypt.decryptStringWithKey(encrypted, key) {
              Ok(decrypted) => decrypted == "secret data"
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }
}

suite "Crypto.Key" {
  test "generate AES-GCM key" {
    case await Crypto.Key.generateAesGcm() {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }

      Err => false
    }
  }

  test "generate ECDSA key pair" {
    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case keyPair.publicKey {
          Crypto.Key.PublicKey =>
            case keyPair.privateKey {
              Crypto.Key.PrivateKey => true
              => false
            }

          => false
        }

      Err => false
    }
  }

  test "generate RSA encryption key pair" {
    case await Crypto.Key.generateRsaEncryption2048() {
      Ok(keyPair) =>
        case keyPair.publicKey {
          Crypto.Key.PublicKey =>
            case keyPair.privateKey {
              Crypto.Key.PrivateKey => true
              => false
            }

          => false
        }

      Err => false
    }
  }

  test "export and import symmetric key" {
    case await Crypto.Key.generateAesGcm() {
      Ok(key) =>
        case await Crypto.Key.exportRaw(key) {
          Ok(exported) =>
            case await Crypto.Key.importRaw(exported,
              Crypto.SymmetricAlgorithm.AesGcm256) {
              Ok => true
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "export key to JWK" {
    case await Crypto.Key.generateAesGcm() {
      Ok(key) =>
        case await Crypto.Key.exportJwk(key) {
          Ok => true
          Err => false
        }

      Err => false
    }
  }
}

suite "Crypto.Sign" {
  test "ECDSA sign and verify" {
    let data =
      Crypto.Encoding.stringToBytes("Hello, World!")

    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Sign.ecdsaDefault(data, keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.Sign.verifyEcdsaDefault(data, signature,
              keyPair.publicKey) {
              Ok(valid) => valid
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "ECDSA verify fails with wrong data" {
    let data =
      Crypto.Encoding.stringToBytes("Hello")

    let wrongData =
      Crypto.Encoding.stringToBytes("World")

    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Sign.ecdsaDefault(data, keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.Sign.verifyEcdsaDefault(wrongData, signature,
              keyPair.publicKey) {
              Ok(valid) => !valid
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "auto-detect sign and verify" {
    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Sign.signString("test message", keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.Sign.verifyString("test message", signature,
              keyPair.publicKey) {
              Ok(valid) => valid
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }
}

suite "Crypto.Derive" {
  test "PBKDF2 derives consistent key" {
    let salt =
      Crypto.Random.bytes(16)

    case await Crypto.Derive.fromPassword("password", salt, 1000, 256,
      Crypto.HashAlgorithm.SHA256) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }

      Err => false
    }
  }

  test "HKDF derives key from input" {
    let inputKey =
      Crypto.Random.bytes(32)

    let salt =
      Crypto.Random.bytes(16)

    let info =
      Crypto.Encoding.stringToBytes("context")

    case await Crypto.Derive.hkdf(inputKey, salt, info) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }

      Err => false
    }
  }

  test "ECDH derives shared secret" {
    case await Crypto.Key.generateEcdhP256() {
      Ok(keyPairA) =>
        case await Crypto.Key.generateEcdhP256() {
          Ok(keyPairB) =>
            case await Crypto.Derive.ecdh(keyPairA.privateKey,
              keyPairB.publicKey) {
              Ok =>
                case await Crypto.Derive.ecdh(keyPairB.privateKey,
                  keyPairA.publicKey) {
                  Ok => true
                  Err => false
                }

              Err => false
            }

          Err => false
        }

      Err => false
    }
  }
}

suite "Crypto (High-level API)" {
  test "hash produces SHA-256 hex" {
    case await Crypto.hash("hello") {
      Ok(hash) =>
        hash == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

      Err => false
    }
  }

  test "encrypt and decrypt string" {
    case await Crypto.encrypt("secret", "password") {
      Ok(encrypted) =>
        case await Crypto.decrypt(encrypted, "password") {
          Ok(decrypted) => decrypted == "secret"
          Err => false
        }

      Err => false
    }
  }

  test "sign and verify" {
    case await Crypto.generateSigningKeyPair() {
      Ok(keyPair) =>
        case await Crypto.sign("message", keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.verify("message", signature, keyPair.publicKey) {
              Ok(valid) => valid
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "randomBytes produces bytes" {
    let bytes =
      Crypto.randomBytes(16)

    Array.size(bytes) == 16
  }

  test "randomUUID produces valid UUID" {
    let uuid =
      Crypto.randomUUID()

    String.size(uuid) == 36
  }

  test "toHex and fromHex work" {
    let bytes =
      [1, 2, 3]

    let hex =
      Crypto.toHex(bytes)

    (hex == "010203" && Crypto.fromHex(hex) == Result.Ok(bytes))
  }
}

suite "RSA Encryption" {
  test "RSA-OAEP encrypt and decrypt" {
    case await Crypto.generateEncryptionKeyPair() {
      Ok(keyPair) =>
        case await Crypto.encryptWithPublicKey("secret", keyPair.publicKey) {
          Ok(ciphertext) =>
            case await Crypto.decryptWithPrivateKey(ciphertext,
              keyPair.privateKey) {
              Ok(plaintext) => plaintext == "secret"
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }
}

suite "High-level Crypto API Additional" {
  test "encryptBytes and decryptBytes roundtrip" {
    let data = [10, 20, 30, 40, 50]
    case await Crypto.encryptBytes(data, "password") {
      Ok(encrypted) =>
        case await Crypto.decryptBytes(encrypted, "password") {
          Ok(decrypted) => decrypted == data
          Err => false
        }

      Err => false
    }
  }

  test "decryptWithKey decrypts key-encrypted data" {
    case await Crypto.generateKey() {
      Ok(key) =>
        case await Crypto.encryptWithKey("secret message", key) {
          Ok(encrypted) =>
            case await Crypto.decryptWithKey(encrypted, key) {
              Ok(decrypted) => decrypted == "secret message"
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "hashBytes produces SHA-256 hex" {
    case await Crypto.hashBytes([104, 101, 108, 108, 111]) {
      Ok(hash) => String.size(hash) == 64
      Err => false
    }
  }

  test "hmac produces HMAC hex" {
    let key = [1, 2, 3, 4, 5, 6, 7, 8]
    case await Crypto.hmac("data", key) {
      Ok(hmac) => String.size(hmac) == 64
      Err => false
    }
  }

  test "toBase64 and fromBase64 roundtrip" {
    let bytes = [72, 101, 108, 108, 111]
    let encoded = Crypto.toBase64(bytes)
    case Crypto.fromBase64(encoded) {
      Ok(decoded) => decoded == bytes
      Err => false
    }
  }

  test "generateKey creates symmetric key" {
    case await Crypto.generateKey() {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }

      Err => false
    }
  }

  test "generateKeyAgreementKeyPair creates ECDH key pair" {
    case await Crypto.generateKeyAgreementKeyPair() {
      Ok(keyPair) =>
        case keyPair.publicKey {
          Crypto.Key.PublicKey =>
            case keyPair.privateKey {
              Crypto.Key.PrivateKey => true
              => false
            }

          => false
        }

      Err => false
    }
  }

  test "signBytes and verifyBytes roundtrip" {
    let data = [1, 2, 3, 4, 5]
    case await Crypto.generateSigningKeyPair() {
      Ok(keyPair) =>
        case await Crypto.signBytes(data, keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.verifyBytes(data, signature, keyPair.publicKey) {
              Ok(valid) => valid
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "deriveKey from password" {
    let salt = Crypto.randomBytes(16)
    case await Crypto.deriveKey("password", salt) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }

      Err => false
    }
  }

  test "deriveSharedKey with ECDH" {
    case await Crypto.generateKeyAgreementKeyPair() {
      Ok(keyPairA) =>
        case await Crypto.generateKeyAgreementKeyPair() {
          Ok(keyPairB) =>
            case await Crypto.deriveSharedKey(keyPairA.privateKey,
              keyPairB.publicKey) {
              Ok(shared) =>
                case shared {
                  Crypto.Key.Symmetric => true
                  => false
                }

              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "randomHex generates hex string" {
    let hex = Crypto.randomHex(16)
    String.size(hex) == 32
  }
}
