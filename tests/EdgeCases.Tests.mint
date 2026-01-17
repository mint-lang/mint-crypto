suite "Edge Cases and Error Handling" {
  test "decrypt with wrong key fails" {
    case await Crypto.Key.generateAesGcm() {
      Ok(key1) =>
        case await Crypto.Key.generateAesGcm() {
          Ok(key2) =>
            case await Crypto.Encrypt.stringWithKey("secret", key1) {
              Ok(encrypted) =>
                case await Crypto.Encrypt.decryptStringWithKey(encrypted, key2) {
                  Ok => false
                  Err => true
                }

              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "sign with wrong key type fails" {
    case await Crypto.Key.generateAesGcm() {
      Ok(symmetricKey) =>
        case await Crypto.Sign.ecdsa([1, 2, 3], symmetricKey, Crypto.HashAlgorithm.SHA256) {
          Ok => false
          Err => true
        }

      Err => false
    }
  }

  test "encrypt with wrong key type fails" {
    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Encrypt.withKey([1, 2, 3], keyPair.publicKey) {
          Ok => false
          Err => true
        }

      Err => false
    }
  }
}
