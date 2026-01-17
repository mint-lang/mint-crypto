suite "Use Case - Secure Message Exchange" {
  test "sender encrypts, receiver decrypts message" {
    let message =
      "Secret message"

    case await Crypto.Key.generateEcdsaP256() {
      Ok(senderKeyPair) =>
        case await Crypto.Key.generateEcdsaP256() {
          Ok(receiverKeyPair) =>
            case await Crypto.Key.generateAesGcm() {
              Ok(aesKey) =>
                case await Crypto.Encrypt.stringWithKey(message, aesKey) {
                  Ok(encrypted) =>
                    case await Crypto.Encrypt.decryptStringWithKey(encrypted,
                      aesKey) {
                      Ok(decrypted) => decrypted == message
                      Err => false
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

  test "message signing and verification" {
    let message =
      "Signed message"

    let messageBytes =
      Crypto.Encoding.stringToBytes(message)

    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Sign.signString(message, keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.Sign.verifyString(message, signature,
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

suite "Use Case - Key Management" {
  test "generate, export, import symmetric key" {
    case await Crypto.Key.generateAesGcm() {
      Ok(key) =>
        case await Crypto.Key.exportRaw(key) {
          Ok(exported) =>
            case await Crypto.Key.importRaw(exported,
              Crypto.SymmetricAlgorithm.AesGcm256) {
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

  test "generate, export, import RSA key pair" {
    case await Crypto.Key.generateRsaEncryption2048() {
      Ok(keyPair) =>
        case await Crypto.Key.exportSpki(keyPair.publicKey) {
          Ok(pubKeyData) =>
            case await Crypto.Key.importSpki(pubKeyData,
              Crypto.AsymmetricAlgorithm.RsaOaep2048) {
              Ok =>
                case await Crypto.Key.exportPkcs8(keyPair.privateKey) {
                  Ok(privKeyData) =>
                    case await Crypto.Key.importPkcs8(privKeyData,
                      Crypto.AsymmetricAlgorithm.RsaOaep2048) {
                      Ok => true
                      Err => false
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

  test "ECDSA key JWK export" {
    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Key.exportJwk(keyPair.publicKey) {
          Ok => true
          Err => false
        }

      Err => false
    }
  }
}

suite "Use Case - Password-Based Encryption" {
  test "user creates account with password encryption" {
    let userData =
      "user_id:12345,email:test@example.com"

    let password =
      "SecurePassword123!"

    case await Crypto.Encrypt.stringWithPassword(userData, password, 100000) {
      Ok(encrypted) =>
        case await Crypto.Encrypt.decryptStringWithPassword(encrypted, password) {
          Ok(decrypted) => decrypted == userData
          Err => false
        }

      Err => false
    }
  }

  test "wrong password prevents access" {
    let secret =
      "confidential data"

    case await Crypto.Encrypt.stringWithPassword(secret, "correct", 1000) {
      Ok(encrypted) =>
        case await Crypto.Encrypt.decryptStringWithPassword(encrypted, "wrong") {
          Ok => false
          Err => true
        }

      Err => false
    }
  }
}

suite "Use Case - Document Signing" {
  test "sign document with RSA-PSS" {
    let document =
      "This is an important document"

    let docBytes =
      Crypto.Encoding.stringToBytes(document)

    case await Crypto.Key.generateRsaPss(2048) {
      Ok(keyPair) =>
        case await Crypto.Sign.rsaPss(docBytes, keyPair.privateKey,
          Crypto.HashAlgorithm.SHA256) {
          Ok(signature) =>
            case await Crypto.Sign.verifyRsaPss(docBytes, signature,
              keyPair.publicKey, Crypto.HashAlgorithm.SHA256) {
              Ok(valid) => valid
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "sign document with ECDSA" {
    let document =
      "Another document to sign"

    let docBytes =
      Crypto.Encoding.stringToBytes(document)

    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Sign.ecdsaDefault(docBytes, keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.Sign.verifyEcdsaDefault(docBytes, signature,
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

suite "Use Case - Secure Key Derivation" {
  test "derive encryption key from password" {
    let password =
      "user_password"

    let salt =
      Crypto.Random.bytes(16)

    case await Crypto.Derive.fromPassword(password, salt) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }

      Err => false
    }
  }

  test "derive multiple keys from single password" {
    let password =
      "master_password"

    let salt =
      Crypto.Random.bytes(16)

    case await Crypto.Derive.fromPassword(password, salt, 10000, 256,
      Crypto.HashAlgorithm.SHA256) {
      Ok(key1) =>
        case await Crypto.Derive.fromPassword(password, salt, 10000, 256,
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

  test "ECDH agreement for shared secret" {
    case await Crypto.Key.generateEcdhP256() {
      Ok(aliceKeys) =>
        case await Crypto.Key.generateEcdhP256() {
          Ok(bobKeys) =>
            case await Crypto.Derive.ecdh(aliceKeys.privateKey,
              bobKeys.publicKey) {
              Ok(sharedSecret1) =>
                case await Crypto.Derive.ecdh(bobKeys.privateKey,
                  aliceKeys.publicKey) {
                  Ok(sharedSecret2) =>
                    case {sharedSecret1, sharedSecret2} {
                      {Crypto.Key.Symmetric, Crypto.Key.Symmetric} => true
                      => false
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

suite "Use Case - Data Integrity" {
  test "HMAC for data integrity verification" {
    let message =
      Crypto.Encoding.stringToBytes("Important data")

    let key =
      Crypto.Encoding.stringToBytes("secret key")

    case await Crypto.Hash.hmacStringHex("Important data", key,
      Crypto.HashAlgorithm.SHA256) {
      Ok(hmac1) =>
        case await Crypto.Hash.hmacStringHex("Important data", key,
          Crypto.HashAlgorithm.SHA256) {
          Ok(hmac2) => hmac1 == hmac2
          Err => false
        }

      Err => false
    }
  }

  test "hash consistency check" {
    let data =
      "Check this data"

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
}
