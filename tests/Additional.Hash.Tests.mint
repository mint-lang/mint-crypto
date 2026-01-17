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
}
