suite "Data Size Variations - Small Data" {
  test "encrypt 1 byte" {
    case await Crypto.Key.generateAesGcm() {
      Ok(key) =>
        case await Crypto.Encrypt.withKey([42], key) {
          Ok(encrypted) =>
            case await Crypto.Encrypt.decryptWithKey(encrypted, key) {
              Ok(decrypted) => decrypted == [42]
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }

  test "encrypt 8 bytes" {
    let data =
      [1, 2, 3, 4, 5, 6, 7, 8]

    case await Crypto.Key.generateAesGcm() {
      Ok(key) =>
        case await Crypto.Encrypt.withKey(data, key) {
          Ok(encrypted) =>
            case await Crypto.Encrypt.decryptWithKey(encrypted, key) {
              Ok(decrypted) => decrypted == data
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }

  test "encrypt 16 bytes" {
    let data =
      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]

    case await Crypto.Key.generateAesGcm() {
      Ok(key) =>
        case await Crypto.Encrypt.withKey(data, key) {
          Ok(encrypted) =>
            case await Crypto.Encrypt.decryptWithKey(encrypted, key) {
              Ok(decrypted) => decrypted == data
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }
}

suite "Data Size Variations - Medium Data" {
  test "encrypt 256 bytes" {
    let randomBytes =
      Crypto.Random.bytes(256)

    let data =
      randomBytes

    case await Crypto.Key.generateAesGcm() {
      Ok(key) =>
        case await Crypto.Encrypt.withKey(data, key) {
          Ok(encrypted) =>
            case await Crypto.Encrypt.decryptWithKey(encrypted, key) {
              Ok(decrypted) => Array.size(decrypted) == 256
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }

  test "encrypt 1024 bytes" {
    let data =
      Crypto.Random.bytes(1024)

    case await Crypto.Key.generateAesGcm() {
      Ok(key) =>
        case await Crypto.Encrypt.withKey(data, key) {
          Ok(encrypted) =>
            case await Crypto.Encrypt.decryptWithKey(encrypted, key) {
              Ok(decrypted) => Array.size(decrypted) == 1024
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }
}

suite "Data Size Variations - Hashing" {
  test "hash empty string" {
    case await Crypto.Hash.digestStringHex("", Crypto.HashAlgorithm.SHA256) {
      Ok(hash) => String.size(hash) == 64
      Err => false
    }
  }

  test "hash single character" {
    case await Crypto.Hash.digestStringHex("a", Crypto.HashAlgorithm.SHA256) {
      Ok(hash) => String.size(hash) == 64
      Err => false
    }
  }

  test "hash long string" {
    let longString =
      String.repeat("test", 100)

    case await Crypto.Hash.digestStringHex(longString, Crypto.HashAlgorithm.SHA256) {
      Ok(hash) => String.size(hash) == 64
      Err => false
    }
  }
}

suite "Data Size Variations - Random Generation" {
  test "generate 1 random byte" {
    let bytes =
      Crypto.Random.bytes(1)

    Array.size(bytes) == 1
  }

  test "generate 128 random bytes" {
    let bytes =
      Crypto.Random.bytes(128)

    Array.size(bytes) == 128
  }

  test "generate 1024 random bytes" {
    let bytes =
      Crypto.Random.bytes(1024)

    Array.size(bytes) == 1024
  }
}

suite "Data Size Variations - Password Encryption" {
  test "encrypt empty string with password" {
    case await Crypto.Encrypt.stringWithPassword("", "password", 1000) {
      Ok(encrypted) =>
        case await Crypto.Encrypt.decryptStringWithPassword(encrypted, "password") {
          Ok(decrypted) => decrypted == ""
          Err => false
        }
      Err => false
    }
  }

  test "encrypt long string with password" {
    let longString =
      String.repeat("Hello World! ", 50)

    case await Crypto.Encrypt.stringWithPassword(longString, "password", 1000) {
      Ok(encrypted) =>
        case await Crypto.Encrypt.decryptStringWithPassword(encrypted, "password") {
          Ok(decrypted) => decrypted == longString
          Err => false
        }
      Err => false
    }
  }
}

suite "Data Size Variations - Signatures" {
  test "sign empty data" {
    let data =
      []

    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Sign.ecdsaDefault(data, keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.Sign.verifyEcdsaDefault(data, signature, keyPair.publicKey) {
              Ok(valid) => valid
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }

  test "sign large data" {
    let data =
      Crypto.Random.bytes(512)

    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Sign.ecdsaDefault(data, keyPair.privateKey) {
          Ok(signature) =>
            case await Crypto.Sign.verifyEcdsaDefault(data, signature, keyPair.publicKey) {
              Ok(valid) => valid
              Err => false
            }
          Err => false
        }
      Err => false
    }
  }
}
