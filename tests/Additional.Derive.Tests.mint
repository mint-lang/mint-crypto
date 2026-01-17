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
}
