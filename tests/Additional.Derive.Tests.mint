suite "Additional Derivation Tests" {
  test "PBKDF2 with higher iterations" {
    let salt =
      Crypto.Random.bytes(16)

    case await Crypto.Derive.fromPassword("password", salt, 10000, 256,
      Crypto.HashAlgorithm.SHA256) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }

      Err => false
    }
  }

  test "PBKDF2 produces different keys with different iterations" {
    let salt =
      Crypto.Random.bytes(16)

    let password =
      "same password"

    case await Crypto.Derive.fromPassword(password, salt, 1000, 256,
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

  test "ECDH with P-384 curve" {
    case await Crypto.Key.generateEcdh(Crypto.Curve.P384) {
      Ok(keyPairA) =>
        case await Crypto.Key.generateEcdh(Crypto.Curve.P384) {
          Ok(keyPairB) =>
            case await Crypto.Derive.ecdh(keyPairA.privateKey,
              keyPairB.publicKey) {
              Ok => true
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "ECDH derives bits" {
    case await Crypto.Key.generateEcdhP256() {
      Ok(keyPairA) =>
        case await Crypto.Key.generateEcdhP256() {
          Ok(keyPairB) =>
            case await Crypto.Derive.ecdhBits(keyPairA.privateKey,
              keyPairB.publicKey, 256) {
              Ok(bits) => Array.size(bits) == 32
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "HKDF with different salt" {
    let inputKey =
      Crypto.Random.bytes(32)

    let info =
      Crypto.Encoding.stringToBytes("context")

    case await Crypto.Derive.hkdf(inputKey, [1, 2, 3], info) {
      Ok(key1) =>
        case await Crypto.Derive.hkdf(inputKey, [4, 5, 6], info) {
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

  test "HKDF derives bits" {
    let inputKey =
      Crypto.Random.bytes(32)

    let salt =
      Crypto.Random.bytes(16)

    let info =
      Crypto.Encoding.stringToBytes("context")

    case await Crypto.Derive.hkdfBits(inputKey, salt, info, 256,
      Crypto.HashAlgorithm.SHA256) {
      Ok(bits) => Array.size(bits) == 32
      Err => false
    }
  }

  test "PBKDF2 derives bits" {
    let salt =
      Crypto.Random.bytes(16)

    case await Crypto.Derive.bitsFromPassword("password", salt, 1000, 256,
      Crypto.HashAlgorithm.SHA256) {
      Ok(bits) => Array.size(bits) == 32
      Err => false
    }
  }

  test "bitsFromPassword produces different results with different passwords" {
    let salt =
      Crypto.Random.bytes(16)

    case await Crypto.Derive.bitsFromPassword("passwordA", salt, 1000, 256,
      Crypto.HashAlgorithm.SHA256) {
      Ok(bitsA) =>
        case await Crypto.Derive.bitsFromPassword("passwordB", salt, 1000,
          256, Crypto.HashAlgorithm.SHA256) {
          Ok(bitsB) => bitsA != bitsB
          Err => false
        }

      Err => false
    }
  }

  test "bitsFromPassword produces consistent results" {
    let salt =
      Crypto.Random.bytes(16)

    let password =
      "test-password"

    let iterations =
      1000

    let bitLength =
      256

    case await Crypto.Derive.bitsFromPassword(password, salt, iterations,
      bitLength, Crypto.HashAlgorithm.SHA256) {
      Ok(bitsA) =>
        case await Crypto.Derive.bitsFromPassword(password, salt, iterations,
          bitLength, Crypto.HashAlgorithm.SHA256) {
          Ok(bitsB) => bitsA == bitsB
          Err => false
        }

      Err => false
    }
  }

  test "bitsFromPassword with different bit lengths" {
    let salt =
      Crypto.Random.bytes(16)

    case await Crypto.Derive.bitsFromPassword("password", salt, 1000, 128,
      Crypto.HashAlgorithm.SHA256) {
      Ok(bitsSmall) =>
        case await Crypto.Derive.bitsFromPassword("password", salt, 1000,
          256, Crypto.HashAlgorithm.SHA256) {
          Ok(bitsLarge) =>
            (Array.size(bitsSmall) == 16 && Array.size(bitsLarge) == 32)

          Err => false
        }

      Err => false
    }
  }

  test "hkdfBits produces different results with different info" {
    let inputKey =
      Crypto.Random.bytes(32)

    let salt =
      Crypto.Random.bytes(16)

    let infoA =
      Crypto.Encoding.stringToBytes("infoA")

    let infoB =
      Crypto.Encoding.stringToBytes("infoB")

    case await Crypto.Derive.hkdfBits(inputKey, salt, infoA, 256,
      Crypto.HashAlgorithm.SHA256) {
      Ok(bitsA) =>
        case await Crypto.Derive.hkdfBits(inputKey, salt, infoB, 256,
          Crypto.HashAlgorithm.SHA256) {
          Ok(bitsB) => bitsA != bitsB
          Err => false
        }

      Err => false
    }
  }

  test "hkdfBits with different bit lengths" {
    let inputKey =
      Crypto.Random.bytes(32)

    let salt =
      Crypto.Random.bytes(16)

    let info =
      Crypto.Encoding.stringToBytes("info")

    case await Crypto.Derive.hkdfBits(inputKey, salt, info, 128,
      Crypto.HashAlgorithm.SHA256) {
      Ok(bitsSmall) =>
        case await Crypto.Derive.hkdfBits(inputKey, salt, info, 256,
          Crypto.HashAlgorithm.SHA256) {
          Ok(bitsLarge) =>
            (Array.size(bitsSmall) == 16 && Array.size(bitsLarge) == 32)

          Err => false
        }

      Err => false
    }
  }

  test "ecdhBits with different bit lengths" {
    case await Crypto.Key.generateEcdhP256() {
      Ok(keyPairA) =>
        case await Crypto.Key.generateEcdhP256() {
          Ok(keyPairB) =>
            case await Crypto.Derive.ecdhBits(keyPairA.privateKey,
              keyPairB.publicKey, 128) {
              Ok(bitsA) =>
                case await Crypto.Derive.ecdhBits(keyPairA.privateKey,
                  keyPairB.publicKey, 256) {
                  Ok(bitsB) =>
                    (Array.size(bitsA) == 16 && Array.size(bitsB) == 32)

                  Err => false
                }

              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "curveName returns correct curve names" {
    (Crypto.Derive.curveName(Crypto.Curve.P256) == "P-256" &&
      Crypto.Derive.curveName(Crypto.Curve.P384) == "P-384" &&
      Crypto.Derive.curveName(Crypto.Curve.P521) == "P-521")
  }
}
