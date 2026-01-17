/*
Hashing operations using SubtleCrypto digest and HMAC.
*/
module Crypto.Hash {
  /*
  Get the SubtleCrypto algorithm name for a hash algorithm.

    Crypto.Hash.algorithmName(Crypto.HashAlgorithm.SHA256)
    // Returns: "SHA-256"
  */
  fun algorithmName (algorithm : Crypto.HashAlgorithm) : String {
    case algorithm {
      Crypto.HashAlgorithm.SHA1 => "SHA-1"
      Crypto.HashAlgorithm.SHA256 => "SHA-256"
      Crypto.HashAlgorithm.SHA384 => "SHA-384"
      Crypto.HashAlgorithm.SHA512 => "SHA-512"
    }
  }

  /*
  Hash data and return raw bytes.

    case await Crypto.Hash.digest([1, 2, 3], Crypto.HashAlgorithm.SHA256) {
      Ok(bytes) => dbg bytes
      Err(error) => dbg "Hashing failed"
    }
  */
  fun digest (
    data : Array(Number),
    algorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, Array(Number))) {
    `
    (async () => {
      try {
        const alg = #{algorithmName(algorithm)};
        const buffer = new Uint8Array(#{data}).buffer;
        const hash = await crypto.subtle.digest(alg, buffer);
        return #{Result.Ok(Crypto.Encoding.arrayBufferToArray(`hash`))};
      } catch (error) {
        return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Hash string data and return raw bytes.

    case await Crypto.Hash.digestString("hello", Crypto.HashAlgorithm.SHA256) {
      Ok(bytes) => dbg bytes
      Err(error) => dbg "Hashing failed"
    }
  */
  fun digestString (
    data : String,
    algorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, Array(Number))) {
    digest(Crypto.Encoding.stringToBytes(data), algorithm)
  }

  /*
  Hash data and return hex string.

    case await Crypto.Hash.digestHex([1, 2, 3], Crypto.HashAlgorithm.SHA256) {
      Ok(hex) => dbg hex
      Err(error) => dbg "Hashing failed"
    }
  */
  fun digestHex (
    data : Array(Number),
    algorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, String)) {
    case await digest(data, algorithm) {
      Ok(bytes) => Result.Ok(Crypto.Encoding.toHex(bytes))
      Err(error) => Result.Err(error)
    }
  }

  /*
  Hash string data and return hex string.

    case await Crypto.Hash.digestStringHex("hello", Crypto.HashAlgorithm.SHA256) {
      Ok(hex) => dbg hex
      Err(error) => dbg "Hashing failed"
    }
  */
  fun digestStringHex (
    data : String,
    algorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, String)) {
    digestHex(Crypto.Encoding.stringToBytes(data), algorithm)
  }

  /*
  Hash data and return base64 string.

    case await Crypto.Hash.digestBase64([1, 2, 3], Crypto.HashAlgorithm.SHA256) {
      Ok(base64) => dbg base64
      Err(error) => dbg "Hashing failed"
    }
  */
  fun digestBase64 (
    data : Array(Number),
    algorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, String)) {
    case await digest(data, algorithm) {
      Ok(bytes) => Result.Ok(Crypto.Encoding.toBase64(bytes))
      Err(error) => Result.Err(error)
    }
  }

  /*
  Hash string data and return base64 string.

    case await Crypto.Hash.digestStringBase64("hello", Crypto.HashAlgorithm.SHA256) {
      Ok(base64) => dbg base64
      Err(error) => dbg "Hashing failed"
    }
  */
  fun digestStringBase64 (
    data : String,
    algorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, String)) {
    digestBase64(Crypto.Encoding.stringToBytes(data), algorithm)
  }

  /*
  Compute HMAC using the specified algorithm and key.

    case await Crypto.Hash.hmac([1, 2, 3], [4, 5, 6], Crypto.HashAlgorithm.SHA256) {
      Ok(hmac) => dbg hmac
      Err(error) => dbg "HMAC failed"
    }
  */
  fun hmac (
    data : Array(Number),
    key : Array(Number),
    algorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, Crypto.Hmac)) {
    `
    (async () => {
      try {
        const alg = #{algorithmName(algorithm)};
        const keyData = new Uint8Array(#{key}).buffer;
        const dataBuffer = new Uint8Array(#{data}).buffer;

        const cryptoKey = await crypto.subtle.importKey(
          'raw',
          keyData,
          { name: 'HMAC', hash: alg },
          false,
          ['sign']
        );

        const signature = await crypto.subtle.sign('HMAC', cryptoKey, dataBuffer);
        const digestBytes = Array.from(new Uint8Array(signature));

        return #{Result.Ok}({ digest: digestBytes, algorithm: alg });
      } catch (error) {
        return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Compute HMAC from string data and key.

    case await Crypto.Hash.hmacString("data", [1, 2, 3], Crypto.HashAlgorithm.SHA256) {
      Ok(hmac) => dbg hmac
      Err(error) => dbg "HMAC failed"
    }
  */
  fun hmacString (
    data : String,
    key : Array(Number),
    algorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, Crypto.Hmac)) {
    hmac(Crypto.Encoding.stringToBytes(data), key, algorithm)
  }

  /*
  Compute HMAC and return hex string.

    case await Crypto.Hash.hmacHex([1, 2, 3], [4, 5, 6], Crypto.HashAlgorithm.SHA256) {
      Ok(hex) => dbg hex
      Err(error) => dbg "HMAC failed"
    }
  */
  fun hmacHex (
    data : Array(Number),
    key : Array(Number),
    algorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, String)) {
    case await hmac(data, key, algorithm) {
      Ok(result) => Result.Ok(Crypto.Encoding.toHex(result.digest))
      Err(error) => Result.Err(error)
    }
  }

  /*
  Compute HMAC from string and return hex string.

    case await Crypto.Hash.hmacStringHex("data", [1, 2, 3], Crypto.HashAlgorithm.SHA256) {
      Ok(hex) => dbg hex
      Err(error) => dbg "HMAC failed"
    }
  */
  fun hmacStringHex (
    data : String,
    key : Array(Number),
    algorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, String)) {
    hmacHex(Crypto.Encoding.stringToBytes(data), key, algorithm)
  }

  /*
  Verify HMAC.

    case await Crypto.Hash.verifyHmac([1, 2, 3], [4, 5, 6], hmacValue) {
      Ok(valid) => dbg valid ? "Valid" : "Invalid"
      Err(error) => dbg "Verification failed"
    }
  */
  fun verifyHmac (
    data : Array(Number),
    key : Array(Number),
    expectedHmac : Crypto.Hmac
  ) : Promise(Result(Crypto.Error, Bool)) {
    `
    (async () => {
      try {
        const keyData = new Uint8Array(#{key}).buffer;
        const dataBuffer = new Uint8Array(#{data}).buffer;
        const algorithm = #{expectedHmac.algorithm};

        const cryptoKey = await crypto.subtle.importKey(
          'raw',
          keyData,
          { name: 'HMAC', hash: algorithm },
          false,
          ['verify']
        );

        const expected = new Uint8Array(#{expectedHmac.digest});
        const isValid = await crypto.subtle.verify('HMAC', cryptoKey, expected, dataBuffer);

        return #{Result.Ok(`isValid`)};
      } catch (error) {
        return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
      }
    })()
    `
  }
}
