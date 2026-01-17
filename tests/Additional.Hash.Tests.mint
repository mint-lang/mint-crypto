suite "Additional Hash Tests" {
  test "SHA-384 produces hash of correct length" {
    case await Crypto.Hash.digestStringHex("hello", Crypto.HashAlgorithm.SHA384) {
      Ok(hash) => String.size(hash) == 96
      Err => false
    }
  }

  test "SHA-384 produces consistent results" {
    case await Crypto.Hash.digestStringHex("test", Crypto.HashAlgorithm.SHA384) {
      Ok(hash1) =>
        case await Crypto.Hash.digestStringHex("test", Crypto.HashAlgorithm.SHA384) {
          Ok(hash2) => hash1 == hash2
          Err => false
        }

      Err => false
    }
  }

  test "SHA-256 and SHA-512 produce different hashes" {
    let data =
      "same data"

    case await Crypto.Hash.digestStringHex(data, Crypto.HashAlgorithm.SHA256) {
      Ok(hash256) =>
        case await Crypto.Hash.digestStringHex(data, Crypto.HashAlgorithm.SHA512) {
          Ok(hash512) => hash256 != hash512
          Err => false
        }

      Err => false
    }
  }

  test "digestBase64 produces base64 output" {
    case await Crypto.Hash.digestBase64([1, 2, 3],
      Crypto.HashAlgorithm.SHA256) {
      Ok(base64) => String.size(base64) > 0
      Err => false
    }
  }

  test "digestStringBase64 produces base64 output" {
    case await Crypto.Hash.digestStringBase64("hello",
      Crypto.HashAlgorithm.SHA256) {
      Ok(base64) => String.size(base64) > 0
      Err => false
    }
  }

  test "digestBase64 roundtrip with fromBase64" {
    case await Crypto.Hash.digestBase64([72, 101, 108, 108, 111],
      Crypto.HashAlgorithm.SHA256) {
      Ok(base64) =>
        case Crypto.Encoding.fromBase64(base64) {
          Ok(bytes) => Array.size(bytes) == 32
          Err => false
        }

      Err => false
    }
  }

  test "digestBase64 with different algorithms" {
    case await Crypto.Hash.digestBase64([1, 2, 3],
      Crypto.HashAlgorithm.SHA256) {
      Ok(baseSha256) =>
        case await Crypto.Hash.digestBase64([1, 2, 3],
          Crypto.HashAlgorithm.SHA512) {
          Ok(baseSha512) => baseSha256 != baseSha512
          Err => false
        }

      Err => false
    }
  }

  test "digestStringBase64 produces consistent output" {
    case await Crypto.Hash.digestStringBase64("test",
      Crypto.HashAlgorithm.SHA256) {
      Ok(baseA) =>
        case await Crypto.Hash.digestStringBase64("test",
          Crypto.HashAlgorithm.SHA256) {
          Ok(baseB) => baseA == baseB
          Err => false
        }

      Err => false
    }
  }

  test "verifyHmac validates correct HMAC" {
    let key =
      Crypto.Encoding.stringToBytes("secret")

    let data =
      [1, 2, 3, 4, 5]

    case await Crypto.Hash.hmac(data, key,
      Crypto.HashAlgorithm.SHA256) {
      Ok(hmac) =>
        case await Crypto.Hash.verifyHmac(data, key, hmac) {
          Ok(valid) => valid
          Err => false
        }

      Err => false
    }
  }

  test "verifyHmac rejects wrong data" {
    let key =
      Crypto.Encoding.stringToBytes("secret")

    let data =
      [1, 2, 3, 4, 5]

    let wrongData =
      [5, 4, 3, 2, 1]

    case await Crypto.Hash.hmac(data, key,
      Crypto.HashAlgorithm.SHA256) {
      Ok(hmac) =>
        case await Crypto.Hash.verifyHmac(wrongData, key, hmac) {
          Ok(valid) => !valid
          Err => false
        }

      Err => false
    }
  }

  test "digestHex produces hex string" {
    case await Crypto.Hash.digestHex([1, 2, 3],
      Crypto.HashAlgorithm.SHA256) {
      Ok(hex) => String.size(hex) == 64
      Err => false
    }
  }

  test "hmacHex produces hex string" {
    let key =
      Crypto.Encoding.stringToBytes("secret")

    case await Crypto.Hash.hmacHex([1, 2, 3], key,
      Crypto.HashAlgorithm.SHA256) {
      Ok(hex) => String.size(hex) == 64
      Err => false
    }
  }

  test "algorithmName returns correct names" {
    (Crypto.Hash.algorithmName(Crypto.HashAlgorithm.SHA256) == "SHA-256" &&
      Crypto.Hash.algorithmName(Crypto.HashAlgorithm.SHA512) == "SHA-512" &&
      Crypto.Hash.algorithmName(Crypto.HashAlgorithm.SHA384) == "SHA-384" &&
      Crypto.Hash.algorithmName(Crypto.HashAlgorithm.SHA1) == "SHA-1")
  }

  test "digest produces bytes array" {
    case await Crypto.Hash.digest([1, 2, 3],
      Crypto.HashAlgorithm.SHA256) {
      Ok(bytes) => Array.size(bytes) == 32
      Err => false
    }
  }

  test "digestString produces bytes array" {
    case await Crypto.Hash.digestString("hello",
      Crypto.HashAlgorithm.SHA256) {
      Ok(bytes) => Array.size(bytes) == 32
      Err => false
    }
  }
}
