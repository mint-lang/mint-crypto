suite "Additional Encryption Tests" {
  test "encryption with different passwords produces different ciphertexts" {
    let plaintext =
      "same message"

    case await Crypto.Encrypt.stringWithPassword(plaintext, "password1", 1000) {
      Ok(encrypted1) =>
        case await Crypto.Encrypt.stringWithPassword(plaintext, "password2", 1000) {
          Ok(encrypted2) => encrypted1.ciphertext != encrypted2.ciphertext
          Err => false
        }

      Err => false
    }
  }

  test "AES-GCM IV is different for each encryption" {
    case await Crypto.Key.generateAesGcm() {
      Ok(key) =>
        case await Crypto.Encrypt.stringWithKey("message", key) {
          Ok(encrypted1) =>
            case await Crypto.Encrypt.stringWithKey("message", key) {
              Ok(encrypted2) => encrypted1.iv != encrypted2.iv
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "AES-CBC encryption roundtrip" {
    case await Crypto.Key.generateSymmetric(Crypto.SymmetricAlgorithm.AesCbc256) {
      Ok(key) =>
        case await Crypto.Encrypt.withKeyCbc([1, 2, 3, 4, 5], key) {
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
}
