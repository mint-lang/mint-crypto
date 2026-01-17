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

  test "AES-CBC and AES-GCM produce different ciphertexts" {
    let testData = [1, 2, 3, 4, 5]
    case await Crypto.Key.generateSymmetric(
      Crypto.SymmetricAlgorithm.AesCbc256) {
      Ok(keyForCbc) =>
        case await Crypto.Key.generateSymmetric(
          Crypto.SymmetricAlgorithm.AesGcm256) {
          Ok(keyForGcm) =>
            case await Crypto.Encrypt.withKeyCbc(testData, keyForCbc) {
              Ok(encryptedCbc) =>
                case await Crypto.Encrypt.withKey(testData, keyForGcm) {
                  Ok(encryptedGcm) =>
                    encryptedCbc.ciphertext != encryptedGcm.ciphertext

                  Err => false
                }

              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "AES-CBC with 128-bit key" {
    case await Crypto.Key.generateSymmetric(
      Crypto.SymmetricAlgorithm.AesCbc128) {
      Ok(key) =>
        case await Crypto.Encrypt.withKeyCbc([10, 20, 30], key) {
          Ok(encrypted) =>
            case await Crypto.Encrypt.decryptWithKey(encrypted, key) {
              Ok(decrypted) => decrypted == [10, 20, 30]
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "AES-CBC wrong key fails decryption" {
    case await Crypto.Key.generateSymmetric(
      Crypto.SymmetricAlgorithm.AesCbc256) {
      Ok(key1) =>
        case await Crypto.Key.generateSymmetric(
          Crypto.SymmetricAlgorithm.AesCbc256) {
          Ok(key2) =>
            case await Crypto.Encrypt.withKeyCbc([1, 2, 3], key1) {
              Ok(encrypted) =>
                case await Crypto.Encrypt.decryptWithKey(encrypted, key2) {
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

  test "withPassword encrypts bytes" {
    case await Crypto.Encrypt.withPassword([1, 2, 3, 4, 5], "password",
      1000) {
      Ok(encrypted) =>
        case await Crypto.Encrypt.decryptWithPassword(encrypted, "password") {
          Ok(decrypted) => decrypted == [1, 2, 3, 4, 5]
          Err => false
        }

      Err => false
    }
  }

  test "decryptWithPassword with wrong password fails" {
    case await Crypto.Encrypt.withPassword([1, 2, 3], "rightpass", 1000) {
      Ok(encrypted) =>
        case await Crypto.Encrypt.decryptWithPassword(encrypted, "wrongpass") {
          Ok => false
          Err => true
        }

      Err => false
    }
  }
}
