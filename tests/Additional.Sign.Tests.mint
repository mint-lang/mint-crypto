suite "Additional Signing Tests" {
  test "RSA-PSS sign and verify" {
    let data =
      Crypto.Encoding.stringToBytes("test message")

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

  test "RSASSA sign and verify" {
    let data =
      Crypto.Encoding.stringToBytes("test message")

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

  test "ECDSA with different hash algorithms" {
    let data =
      Crypto.Encoding.stringToBytes("test")

    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Sign.ecdsa(data, keyPair.privateKey, Crypto.HashAlgorithm.SHA384) {
          Ok(signature) =>
            case await Crypto.Sign.verifyEcdsa(data, signature, keyPair.publicKey, Crypto.HashAlgorithm.SHA384) {
              Ok(valid) => valid
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "signature verification fails with wrong data" {
    let data =
      Crypto.Encoding.stringToBytes("original")

    let wrongData =
      Crypto.Encoding.stringToBytes("different")

    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Sign.ecdsaDefault(data, keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.Sign.verifyEcdsaDefault(wrongData, signature, keyPair.publicKey) {
              Ok(valid) => !valid
              Err => true
            }

          Err => false
        }

      Err => false
    }
  }

  test "sign and verify with auto-detection" {
    let data = [1, 2, 3, 4, 5]
    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Sign.sign(data, keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.Sign.verify(data, signature, keyPair.publicKey) {
              Ok(valid) => valid
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "ecdsaString signs string data" {
    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Sign.ecdsaString("test message", keyPair.privateKey,
          Crypto.HashAlgorithm.SHA256) {
          Ok(signature) =>
            case await Crypto.Sign.verifyEcdsa(
              Crypto.Encoding.stringToBytes("test message"), signature,
              keyPair.publicKey, Crypto.HashAlgorithm.SHA256) {
              Ok(valid) => valid
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "rsaPssDefault signs with RSA-PSS" {
    case await Crypto.Key.generateRsaPss(2048) {
      Ok(keyPair) =>
        case await Crypto.Sign.rsaPssDefault([1, 2, 3], keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.Sign.verifyRsaPssDefault([1, 2, 3], signature,
              keyPair.publicKey) {
              Ok(valid) => valid
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "rsaPssString signs string with RSA-PSS" {
    case await Crypto.Key.generateRsaPss(2048) {
      Ok(keyPair) =>
        case await Crypto.Sign.rsaPssString("test", keyPair.privateKey,
          Crypto.HashAlgorithm.SHA256) {
          Ok(signature) =>
            case await Crypto.Sign.verifyRsaPss(
              Crypto.Encoding.stringToBytes("test"), signature,
              keyPair.publicKey, Crypto.HashAlgorithm.SHA256) {
              Ok(valid) => valid
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "rsassaString signs string with RSASSA-PKCS1-v1_5" {
    case await Crypto.Key.generateRsassa(2048) {
      Ok(keyPair) =>
        case await Crypto.Sign.rsassaString("test", keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.Sign.verifyRsassa(
              Crypto.Encoding.stringToBytes("test"), signature,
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
