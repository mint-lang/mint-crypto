// Key derivation functions using PBKDF2, HKDF, and ECDH.
module Crypto.Derive {
  // Default iterations for PBKDF2
  const DEFAULT_ITERATIONS = 100000

  // Default key length in bits
  const DEFAULT_KEY_LENGTH = 256

  /*
  Derive a key from a password using PBKDF2.

    {
      let derived =
        Crypto.Derive.fromPassword(
          hashAlgorithm: Crypto.HashAlgorithm.SHA256,
          password: "password",
          iterations: 100000,
          keyLength: 256,
          salt: salt)

      case await derived {
        Err(error) => dbg "Derivation failed"
        Ok(key) => dbg "Key derived"
      }
    }
  */
  fun fromPassword (
    password : String,
    salt : Array(Number),
    iterations : Number = DEFAULT_ITERATIONS,
    keyLength : Number = DEFAULT_KEY_LENGTH,
    hashAlgorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, Crypto.Key)) {
    `
    (async () => {
      try {
        const hash =
          #{Crypto.Hash.algorithmName(hashAlgorithm)};

        const passwordBuffer =
          new TextEncoder().encode(#{password});

        const saltBuffer =
          new Uint8Array(#{salt});

        const baseKey =
          await crypto.subtle.importKey(
            'raw', passwordBuffer,'PBKDF2', false, ['deriveKey']);

        const derivedKey =
          await crypto.subtle.deriveKey(
            {
              name: 'PBKDF2',
              salt: saltBuffer,
              iterations: #{iterations},
              hash: hash
            },
            baseKey,
            { name: 'AES-GCM', length: #{keyLength} },
            true, ['encrypt', 'decrypt']);

        return #{Result.Ok(Crypto.Key.Symmetric(`derivedKey`))};
      } catch (error) {
        return #{Result.Err(Crypto.Error.DerivationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Derive raw bits from a password using PBKDF2.

    case await Crypto.Derive.bitsFromPassword("password", salt, 100000, 256, Crypto.HashAlgorithm.SHA256) {
      Ok(bits) => dbg bits
      Err(error) => dbg "Derivation failed"
    }
  */
  fun bitsFromPassword (
    password : String,
    salt : Array(Number),
    iterations : Number = DEFAULT_ITERATIONS,
    bitLength : Number = 256,
    hashAlgorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, Array(Number))) {
    `
    (async () => {
      try {
        const hash = #{Crypto.Hash.algorithmName(hashAlgorithm)};
        const passwordBuffer = new TextEncoder().encode(#{password});
        const saltBuffer = new Uint8Array(#{salt});

        const baseKey = await crypto.subtle.importKey(
          'raw',
          passwordBuffer,
          'PBKDF2',
          false,
          ['deriveBits']
        );

        const derivedBits = await crypto.subtle.deriveBits(
          {
            name: 'PBKDF2',
            salt: saltBuffer,
            iterations: #{iterations},
            hash: hash
          },
          baseKey,
          #{bitLength}
        );

        return #{Result.Ok(Crypto.Encoding.arrayBufferToArray(`derivedBits`))};
      } catch (error) {
        return #{Result.Err(Crypto.Error.DerivationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Derive a key using HKDF (HMAC-based Key Derivation Function).

    case await Crypto.Derive.hkdf(key, salt, info, 256, Crypto.HashAlgorithm.SHA256) {
      Ok(derivedKey) => dbg "Key derived"
      Err(error) => dbg "Derivation failed"
    }
  */
  fun hkdf (
    inputKey : Array(Number),
    salt : Array(Number),
    info : Array(Number),
    keyLength : Number = DEFAULT_KEY_LENGTH,
    hashAlgorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, Crypto.Key)) {
    `
    (async () => {
      try {
        const hash = #{Crypto.Hash.algorithmName(hashAlgorithm)};
        const keyBuffer = new Uint8Array(#{inputKey});
        const saltBuffer = new Uint8Array(#{salt});
        const infoBuffer = new Uint8Array(#{info});

        const baseKey = await crypto.subtle.importKey(
          'raw',
          keyBuffer,
          'HKDF',
          false,
          ['deriveKey']
        );

        const derivedKey = await crypto.subtle.deriveKey(
          {
            name: 'HKDF',
            hash: hash,
            salt: saltBuffer,
            info: infoBuffer
          },
          baseKey,
          { name: 'AES-GCM', length: #{keyLength} },
          true,
          ['encrypt', 'decrypt']
        );

        return #{Result.Ok(Crypto.Key.Symmetric(`derivedKey`))};
      } catch (error) {
        return #{Result.Err(Crypto.Error.DerivationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Derive raw bits using HKDF.

    case await Crypto.Derive.hkdfBits(key, salt, info, 256, Crypto.HashAlgorithm.SHA256) {
      Ok(bits) => dbg bits
      Err(error) => dbg "Derivation failed"
    }
  */
  fun hkdfBits (
    inputKey : Array(Number),
    salt : Array(Number),
    info : Array(Number),
    bitLength : Number = 256,
    hashAlgorithm : Crypto.HashAlgorithm = Crypto.HashAlgorithm.SHA256
  ) : Promise(Result(Crypto.Error, Array(Number))) {
    `
    (async () => {
      try {
        const hash = #{Crypto.Hash.algorithmName(hashAlgorithm)};
        const keyBuffer = new Uint8Array(#{inputKey});
        const saltBuffer = new Uint8Array(#{salt});
        const infoBuffer = new Uint8Array(#{info});

        const baseKey = await crypto.subtle.importKey(
          'raw',
          keyBuffer,
          'HKDF',
          false,
          ['deriveBits']
        );

        const derivedBits = await crypto.subtle.deriveBits(
          {
            name: 'HKDF',
            hash: hash,
            salt: saltBuffer,
            info: infoBuffer
          },
          baseKey,
          #{bitLength}
        );

        return #{Result.Ok(Crypto.Encoding.arrayBufferToArray(`derivedBits`))};
      } catch (error) {
        return #{Result.Err(Crypto.Error.DerivationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Get the curve name for SubtleCrypto.

    Crypto.Derive.curveName(Crypto.Curve.P256)
    // Returns: "P-256"
  */
  fun curveName (curve : Crypto.Curve) : String {
    case curve {
      Crypto.Curve.P256 => "P-256"
      Crypto.Curve.P384 => "P-384"
      Crypto.Curve.P521 => "P-521"
    }
  }

  /*
  Derive a shared secret using ECDH.

    case await Crypto.Derive.ecdh(privateKey, publicKey) {
      Ok(sharedSecret) => dbg "Shared secret derived"
      Err(error) => dbg "Derivation failed"
    }
  */
  fun ecdh (
    privateKey : Crypto.Key,
    publicKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.Key)) {
    case Crypto.Key.Internal.privateToObject(privateKey) {
      Maybe.Just(privKey) =>
        case Crypto.Key.Internal.publicToObject(publicKey) {
          Maybe.Just(pubKey) =>
            `
            (async () => {
              try {
                const pk = #{privKey};
                const pb = #{pubKey};

                const derivedKey = await crypto.subtle.deriveKey(
                  {
                    name: 'ECDH',
                    public: pb
                  },
                  pk,
                  { name: 'AES-GCM', length: 256 },
                  true,
                  ['encrypt', 'decrypt']
                );

                return #{Result.Ok(Crypto.Key.Symmetric(`derivedKey`))};
              } catch (error) {
                return #{Result.Err(Crypto.Error.DerivationFailed(`error.message`))};
              }
            })()
            `

          _ =>
            Promise.resolve(
              Result.Err(Crypto.Error.InvalidKey("Invalid key types for ECDH")))
        }

      _ =>
        Promise.resolve(
          Result.Err(Crypto.Error.InvalidKey("Invalid key types for ECDH")))
    }
  }

  /*
  Derive raw bits using ECDH.

    case await Crypto.Derive.ecdhBits(privateKey, publicKey, 256) {
      Ok(bits) => dbg bits
      Err(error) => dbg "Derivation failed"
    }
  */
  fun ecdhBits (
    privateKey : Crypto.Key,
    publicKey : Crypto.Key,
    bitLength : Number
  ) : Promise(Result(Crypto.Error, Array(Number))) {
    case Crypto.Key.Internal.privateToObject(privateKey) {
      Maybe.Just(privKey) =>
        case Crypto.Key.Internal.publicToObject(publicKey) {
          Maybe.Just(pubKey) =>
            `
            (async () => {
              try {
                const pk = #{privKey};
                const pb = #{pubKey};

                const derivedBits = await crypto.subtle.deriveBits(
                  {
                    name: 'ECDH',
                    public: pb
                  },
                  pk,
                  #{bitLength}
                );

                return #{Result.Ok(Crypto.Encoding.arrayBufferToArray(`derivedBits`))};
              } catch (error) {
                return #{Result.Err(Crypto.Error.DerivationFailed(`error.message`))};
              }
            })()
            `

          _ =>
            Promise.resolve(
              Result.Err(Crypto.Error.InvalidKey("Invalid key types for ECDH")))
        }

      _ =>
        Promise.resolve(
          Result.Err(Crypto.Error.InvalidKey("Invalid key types for ECDH")))
    }
  }
}
