suite "Algorithm Combinations - Symmetric Encryption" {
  test "AES-GCM-256 full cycle" {
    case await Crypto.Key.generateSymmetric(Crypto.SymmetricAlgorithm.AesGcm256) {
      Ok(key) =>
        case await Crypto.Encrypt.withKey([1, 2, 3, 4, 5], key) {
          Ok(encrypted) =>
            case await Crypto.Encrypt.decryptWithKey(encrypted, key) {
              Ok(decrypted) => decrypted == [1, 2, 3, 4, 5]
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }

  test "AES-GCM-128 encryption" {
    case await Crypto.Key.generateSymmetric(Crypto.SymmetricAlgorithm.AesGcm128) {
      Ok(key) =>
        case await Crypto.Encrypt.withKey([72, 101, 108, 108, 111], key) {
          Ok(encrypted) => encrypted.algorithm == "AES-GCM"
          Err => false
        }
      Err => false
    }
  }

  test "AES-CBC-256 encryption" {
    case await Crypto.Key.generateSymmetric(Crypto.SymmetricAlgorithm.AesCbc256) {
      Ok(key) =>
        case await Crypto.Encrypt.withKeyCbc([1, 2, 3], key) {
          Ok(encrypted) => encrypted.algorithm == "AES-CBC"
          Err => false
        }
      Err => false
    }
  }

  test "AES-CBC-128 encryption" {
    case await Crypto.Key.generateSymmetric(Crypto.SymmetricAlgorithm.AesCbc128) {
      Ok(key) =>
        case await Crypto.Encrypt.withKeyCbc([1, 2, 3, 4, 5, 6, 7, 8], key) {
          Ok => true
          Err => false
        }
      Err => false
    }
  }

  test "AES-CTR-256 key generation" {
    case await Crypto.Key.generateSymmetric(Crypto.SymmetricAlgorithm.AesCtr256) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }
      Err => false
    }
  }

  test "AES-CTR-128 key generation" {
    case await Crypto.Key.generateSymmetric(Crypto.SymmetricAlgorithm.AesCtr128) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }
      Err => false
    }
  }
}

suite "Algorithm Combinations - RSA" {
  test "RSA-OAEP-2048 encrypt/decrypt" {
    let plaintext =
      [72, 101, 108, 108, 111]

    case await Crypto.Key.generateRsaEncryption(2048) {
      Ok(keyPair) =>
        case await Crypto.Encrypt.withPublicKey(plaintext, keyPair.publicKey) {
          Ok(ciphertext) =>
            case await Crypto.Encrypt.decryptWithPrivateKey(ciphertext, keyPair.privateKey) {
              Ok(decrypted) => decrypted == plaintext
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }

  test "RSA-PSS-2048 sign/verify" {
    let data =
      [1, 2, 3, 4, 5]

    case await Crypto.Key.generateRsaPss(2048) {
      Ok(keyPair) =>
        case await Crypto.Sign.rsaPss(data, keyPair.privateKey, Crypto.HashAlgorithm.SHA256) {
          Ok(signature) =>
            case await Crypto.Sign.verifyRsaPss(data, signature, keyPair.publicKey, Crypto.HashAlgorithm.SHA256) {
              Ok(valid) => valid
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }

  test "RSASSA-PKCS1-v1_5-2048 sign/verify" {
    let data =
      Crypto.Encoding.stringToBytes("test data")

    case await Crypto.Key.generateRsassa(2048) {
      Ok(keyPair) =>
        case await Crypto.Sign.rsassa(data, keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.Sign.verifyRsassa(data, signature, keyPair.publicKey) {
              Ok(valid) => valid
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }
}

suite "Algorithm Combinations - ECDSA" {
  test "ECDSA-P256-SHA256 sign/verify" {
    let data =
      [1, 2, 3]

    case await Crypto.Key.generateEcdsa(Crypto.Curve.P256) {
      Ok(keyPair) =>
        case await Crypto.Sign.ecdsa(data, keyPair.privateKey, Crypto.HashAlgorithm.SHA256) {
          Ok(sig) =>
            case await Crypto.Sign.verifyEcdsa(data, sig, keyPair.publicKey, Crypto.HashAlgorithm.SHA256) {
              Ok(valid) => valid
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }

  test "ECDSA-P384-SHA384 sign/verify" {
    let data =
      [1, 2, 3, 4, 5]

    case await Crypto.Key.generateEcdsa(Crypto.Curve.P384) {
      Ok(keyPair) =>
        case await Crypto.Sign.ecdsa(data, keyPair.privateKey, Crypto.HashAlgorithm.SHA384) {
          Ok(sig) =>
            case await Crypto.Sign.verifyEcdsa(data, sig, keyPair.publicKey, Crypto.HashAlgorithm.SHA384) {
              Ok(valid) => valid
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }

  test "ECDSA-P521-SHA512 sign/verify" {
    let data =
      Crypto.Encoding.stringToBytes("large key test")

    case await Crypto.Key.generateEcdsa(Crypto.Curve.P521) {
      Ok(keyPair) =>
        case await Crypto.Sign.ecdsa(data, keyPair.privateKey, Crypto.HashAlgorithm.SHA512) {
          Ok(sig) =>
            case await Crypto.Sign.verifyEcdsa(data, sig, keyPair.publicKey, Crypto.HashAlgorithm.SHA512) {
              Ok(valid) => valid
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }
}

suite "Algorithm Combinations - ECDH" {
  test "ECDH-P256 key agreement" {
    case await Crypto.Key.generateEcdh(Crypto.Curve.P256) {
      Ok(keyPairA) =>
        case await Crypto.Key.generateEcdh(Crypto.Curve.P256) {
          Ok(keyPairB) =>
            case await Crypto.Derive.ecdh(keyPairA.privateKey, keyPairB.publicKey) {
              Ok => true
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }

  test "ECDH-P384 key agreement" {
    case await Crypto.Key.generateEcdh(Crypto.Curve.P384) {
      Ok(keyPairA) =>
        case await Crypto.Key.generateEcdh(Crypto.Curve.P384) {
          Ok(keyPairB) =>
            case await Crypto.Derive.ecdh(keyPairA.privateKey, keyPairB.publicKey) {
              Ok => true
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }

  test "ECDH-P521 key agreement" {
    case await Crypto.Key.generateEcdh(Crypto.Curve.P521) {
      Ok(keyPairA) =>
        case await Crypto.Key.generateEcdh(Crypto.Curve.P521) {
          Ok(keyPairB) =>
            case await Crypto.Derive.ecdh(keyPairA.privateKey, keyPairB.publicKey) {
              Ok => true
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }
}

suite "Algorithm Combinations - Key Derivation" {
  test "PBKDF2-SHA256 derivation" {
    let salt =
      Crypto.Random.bytes(16)

    case await Crypto.Derive.fromPassword("password", salt, 1000, 256, Crypto.HashAlgorithm.SHA256) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }
      Err => false
    }
  }

  test "PBKDF2-SHA512 derivation" {
    let salt =
      Crypto.Random.bytes(16)

    case await Crypto.Derive.fromPassword("password", salt, 1000, 256, Crypto.HashAlgorithm.SHA512) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }
      Err => false
    }
  }

  test "HKDF-SHA256 derivation" {
    let inputKey =
      Crypto.Random.bytes(32)

    case await Crypto.Derive.hkdf(inputKey, [1, 2, 3], [4, 5, 6], 256, Crypto.HashAlgorithm.SHA256) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }
      Err => false
    }
  }

  test "HKDF-SHA512 derivation" {
    let inputKey =
      Crypto.Random.bytes(32)

    case await Crypto.Derive.hkdf(inputKey, [1, 2, 3], [4, 5, 6], 256, Crypto.HashAlgorithm.SHA512) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }
      Err => false
    }
  }
}
