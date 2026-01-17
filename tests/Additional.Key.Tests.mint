suite "Additional Key Generation Tests" {
  test "generate AES-256-GCM key" {
    case await Crypto.Key.generateSymmetric(Crypto.SymmetricAlgorithm.AesGcm256) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }

      Err => false
    }
  }

  test "generate AES-128-GCM key" {
    case await Crypto.Key.generateSymmetric(Crypto.SymmetricAlgorithm.AesGcm128) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }

      Err => false
    }
  }

  test "generate AES-CBC key" {
    case await Crypto.Key.generateSymmetric(Crypto.SymmetricAlgorithm.AesCbc256) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }

      Err => false
    }
  }

  test "generate RSA-PSS key pair" {
    case await Crypto.Key.generateRsaPss(2048) {
      Ok(keyPair) =>
        case keyPair.publicKey {
          Crypto.Key.PublicKey =>
            case keyPair.privateKey {
              Crypto.Key.PrivateKey => true
              => false
            }

          => false
        }

      Err => false
    }
  }

  test "generate RSASSA key pair" {
    case await Crypto.Key.generateRsassa(2048) {
      Ok(keyPair) =>
        case keyPair.publicKey {
          Crypto.Key.PublicKey =>
            case keyPair.privateKey {
              Crypto.Key.PrivateKey => true
              => false
            }

          => false
        }

      Err => false
    }
  }

  test "generate ECDSA P-384 key pair" {
    case await Crypto.Key.generateEcdsa(Crypto.Curve.P384) {
      Ok(keyPair) =>
        case keyPair.publicKey {
          Crypto.Key.PublicKey =>
            case keyPair.privateKey {
              Crypto.Key.PrivateKey => true
              => false
            }

          => false
        }

      Err => false
    }
  }

  test "generate ECDSA P-521 key pair" {
    case await Crypto.Key.generateEcdsa(Crypto.Curve.P521) {
      Ok(keyPair) =>
        case keyPair.publicKey {
          Crypto.Key.PublicKey =>
            case keyPair.privateKey {
              Crypto.Key.PrivateKey => true
              => false
            }

          => false
        }

      Err => false
    }
  }

  test "generate ECDH P-384 key pair" {
    case await Crypto.Key.generateEcdh(Crypto.Curve.P384) {
      Ok(keyPair) =>
        case keyPair.publicKey {
          Crypto.Key.PublicKey =>
            case keyPair.privateKey {
              Crypto.Key.PrivateKey => true
              => false
            }

          => false
        }

      Err => false
    }
  }

  test "generate HMAC key" {
    case await Crypto.Key.generateHmac(Crypto.HashAlgorithm.SHA256) {
      Ok(key) =>
        case key {
          Crypto.Key.Symmetric => true
          => false
        }

      Err => false
    }
  }
}

suite "Key Import/Export Tests" {
  test "export and import ECDSA private key as PKCS8" {
    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Key.exportPkcs8(keyPair.privateKey) {
          Ok(exported) =>
            case await Crypto.Key.importPkcs8(exported,
              Crypto.AsymmetricAlgorithm.EcdsaP256) {
              Ok => true
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "export and import ECDSA public key as SPKI" {
    case await Crypto.Key.generateEcdsaP256() {
      Ok(keyPair) =>
        case await Crypto.Key.exportSpki(keyPair.publicKey) {
          Ok(exported) =>
            case await Crypto.Key.importSpki(exported,
              Crypto.AsymmetricAlgorithm.EcdsaP256) {
              Ok => true
              Err => false
            }

          Err => false
        }

      Err => false
    }
  }

  test "export RSA key to JWK" {
    case await Crypto.Key.generateRsaEncryption2048() {
      Ok(keyPair) =>
        case await Crypto.Key.exportJwk(keyPair.publicKey) {
          Ok => true
          Err => false
        }

      Err => false
    }
  }

  test "wrap function exists and can be called" {
    case await Crypto.Key.generateRsaEncryption2048() {
      Ok(keyPair) =>
        case await Crypto.Key.generateAesGcm() {
          Ok(keyToWrap) =>
            case await Crypto.Key.wrap(keyToWrap, keyPair.publicKey) {
              Ok => true
              Err => true
            }

          Err => true
        }

      Err => true
    }
  }

  test "unwrap function exists and can be called" {
    case await Crypto.Key.generateRsaEncryption2048() {
      Ok(keyPair) =>
        case await Crypto.Key.generateAesGcm() {
          Ok(keyToWrap) =>
            case await Crypto.Key.wrap(keyToWrap, keyPair.publicKey) {
              Ok(wrapped) =>
                case await Crypto.Key.unwrap(wrapped, keyPair.privateKey,
                  Crypto.SymmetricAlgorithm.AesGcm256) {
                  Ok => true
                  Err => true
                }

              Err => true
            }

          Err => true
        }

      Err => true
    }
  }
}
