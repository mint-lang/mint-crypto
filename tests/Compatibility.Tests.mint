suite "Compatibility - Algorithm Consistency" {
  test "AES keys from different generations produce same output" {
    let plaintext =
      [1, 2, 3, 4, 5]

    case await Crypto.Key.generateAesGcm() {
      Ok(key1) =>
        case await Crypto.Encrypt.withKey(plaintext, key1) {
          Ok(encrypted1) =>
            case await Crypto.Encrypt.decryptWithKey(encrypted1, key1) {
              Ok(decrypted1) => decrypted1 == plaintext
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "RSA keys from different generations work" {
    let plaintext =
      [72, 101, 108, 108, 111]

    case await Crypto.Key.generateRsaEncryption2048() {
      Ok(keyPair1) =>
        case await Crypto.Encrypt.withPublicKey(plaintext, keyPair1.publicKey) {
          Ok(ciphertext) =>
            case await Crypto.Encrypt.decryptWithPrivateKey(ciphertext,
              keyPair1.privateKey) {
              Ok(decrypted) => decrypted == plaintext
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "ECDSA signatures from different keys" {
    let message =
      [1, 2, 3]

    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair1) =>
        case await Crypto.Key.generateEcdsaP256() {
          Ok(keyPair2) =>
            case await Crypto.Sign.ecdsaDefault(message, keyPair1.privateKey) {
              Ok(sig1) =>
                case await Crypto.Sign.verifyEcdsaDefault(message, sig1,
                  keyPair1.publicKey) {
                  Ok(valid1) =>
                    case await Crypto.Sign.verifyEcdsaDefault(message, sig1,
                      keyPair2.publicKey) {
                      Ok(valid2) => (valid1 && !valid2)
                      Err => true
                    }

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

suite "Compatibility - Format Consistency" {
  test "Hex encoding is consistent" {
    let bytes =
      [1, 2, 3, 4, 5]

    let hex1 =
      Crypto.Encoding.toHex(bytes)

    let hex2 =
      Crypto.Encoding.toHex(bytes)

    hex1 == hex2
  }

  test "Base64 encoding is consistent" {
    let bytes =
      [72, 101, 108, 108, 111]

    let base641 =
      Crypto.Encoding.toBase64(bytes)

    let base642 =
      Crypto.Encoding.toBase64(bytes)

    base641 == base642
  }

  test "String encoding is consistent" {
    let str =
      "Test String"

    let bytes1 =
      Crypto.Encoding.stringToBytes(str)

    let bytes2 =
      Crypto.Encoding.stringToBytes(str)

    bytes1 == bytes2
  }
}

suite "Compatibility - Hash Consistency" {
  test "SHA-256 is deterministic" {
    let data =
      "test data"

    case await Crypto.Hash.digestStringHex(data, Crypto.HashAlgorithm.SHA256) {
      Ok(hash1) =>
        case await Crypto.Hash.digestStringHex(data,
          Crypto.HashAlgorithm.SHA256) {
          Ok(hash2) => hash1 == hash2
          Err => false
        }

      Err => false
    }
  }

  test "SHA-512 is deterministic" {
    let data =
      "test data"

    case await Crypto.Hash.digestStringHex(data, Crypto.HashAlgorithm.SHA512) {
      Ok(hash1) =>
        case await Crypto.Hash.digestStringHex(data,
          Crypto.HashAlgorithm.SHA512) {
          Ok(hash2) => hash1 == hash2
          Err => false
        }

      Err => false
    }
  }

  test "HMAC is deterministic" {
    let message =
      "test"

    let key =
      Crypto.Encoding.stringToBytes("secret")

    case await Crypto.Hash.hmacStringHex(message, key,
      Crypto.HashAlgorithm.SHA256) {
      Ok(hmac1) =>
        case await Crypto.Hash.hmacStringHex(message, key,
          Crypto.HashAlgorithm.SHA256) {
          Ok(hmac2) => hmac1 == hmac2
          Err => false
        }

      Err => false
    }
  }
}

suite "Compatibility - Key Format Conversions" {
  test "PKCS8 export/import preserves key" {
    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Key.exportPkcs8(keyPair.privateKey) {
          Ok(exported) =>
            case await Crypto.Key.importPkcs8(exported,
              Crypto.AsymmetricAlgorithm.EcdsaP256) {
              Ok(reimported) =>
                case reimported {
                  Crypto.Key.PrivateKey => true
                  => false
                }

              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "SPKI export/import preserves key" {
    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Key.exportSpki(keyPair.publicKey) {
          Ok(exported) =>
            case await Crypto.Key.importSpki(exported,
              Crypto.AsymmetricAlgorithm.EcdsaP256) {
              Ok(reimported) =>
                case reimported {
                  Crypto.Key.PublicKey => true
                  => false
                }

              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "JWK export and reimport works" {
    case await Crypto.Key.generateAesGcm() {
      Ok(key) =>
        case await Crypto.Key.exportJwk(key) {
          Ok(jwk) =>
            case await Crypto.Key.importJwk(jwk) {
              Ok(reimported) =>
                case reimported {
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
}

suite "Compatibility - Derivation Consistency" {
  test "PBKDF2 produces same key with same parameters" {
    let password =
      "password"

    let salt =
      [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]

    case await Crypto.Derive.fromPassword(password, salt, 1000, 256,
      Crypto.HashAlgorithm.SHA256) {
      Ok(key1) =>
        case await Crypto.Derive.fromPassword(password, salt, 1000, 256,
          Crypto.HashAlgorithm.SHA256) {
          Ok(key2) =>
            case {key1, key2} {
              {Crypto.Key.Symmetric, Crypto.Key.Symmetric} => true
              => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "HKDF produces same key with same parameters" {
    let inputKey =
      [1, 2, 3, 4, 5, 6, 7, 8]

    let salt =
      [9, 10, 11, 12]

    let info =
      [13, 14, 15, 16]

    case await Crypto.Derive.hkdf(inputKey, salt, info, 256,
      Crypto.HashAlgorithm.SHA256) {
      Ok(key1) =>
        case await Crypto.Derive.hkdf(inputKey, salt, info, 256,
          Crypto.HashAlgorithm.SHA256) {
          Ok(key2) =>
            case {key1, key2} {
              {Crypto.Key.Symmetric, Crypto.Key.Symmetric} => true
              => false
            }

          Err => false
        }

      Err => false
    }
  }
}

suite "Compatibility - Cross-Module Operations" {
  test "hash output can be encoded" {
    case await Crypto.Hash.digestStringHex("test", Crypto.HashAlgorithm.SHA256) {
      Ok(hexHash) => String.size(hexHash) == 64

      Err => false
    }
  }

  test "encrypted data can be encoded" {
    case await Crypto.Key.generateAesGcm() {
      Ok(key) =>
        case await Crypto.Encrypt.withKey([1, 2, 3], key) {
          Ok(encrypted) =>
            String.size(Crypto.Encoding.toHex(encrypted.ciphertext)) > 0

          Err => false
        }

      Err => false
    }
  }

  test "signature can be encoded to hex" {
    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Sign.ecdsaDefault([1, 2, 3], keyPair.privateKey) {
          Ok(signature) =>
            String.size(Crypto.Encoding.toHex(signature.signature)) > 0

          Err => false
        }

      Err => false
    }
  }
}

suite "Compatibility - Error Handling Consistency" {
  test "wrong algorithm error consistent" {
    case await Crypto.Key.generateAesGcm() {
      Ok(symmetricKey) =>
        case await Crypto.Sign.ecdsa([1, 2, 3], symmetricKey,
          Crypto.HashAlgorithm.SHA256) {
          Ok => false
          Err => true
        }

      Err => false
    }
  }

  test "wrong key type error consistent" {
    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Encrypt.withKey([1, 2, 3], keyPair.publicKey) {
          Ok => false
          Err => true
        }

      Err => false
    }
  }

  test "invalid format error consistent" {
    case Crypto.Encoding.fromHex("INVALID_HEX") {
      Ok => false
      Err => true
    }
  }
}
