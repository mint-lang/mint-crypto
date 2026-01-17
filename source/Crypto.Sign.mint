/*
Digital signature operations using SubtleCrypto.
*/
module Crypto.Sign {
  /*
  Sign data with ECDSA.

    case await Crypto.Sign.ecdsa([1, 2, 3], privateKey, Crypto.HashAlgorithm.SHA256) {
      Ok(signature) => dbg "Signed"
      Err(error) => dbg "Signing failed"
    }
  */
  fun ecdsa (
    data : Array(Number),
    privateKey : Crypto.Key,
    hashAlgorithm : Crypto.HashAlgorithm
  ) : Promise(Result(Crypto.Error, Crypto.Signature)) {
    case Crypto.Key.Internal.privateToObject(privateKey) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Expected private key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const hash = #{Crypto.Hash.algorithmName(hashAlgorithm)};
            const dataBuffer = new Uint8Array(#{data}).buffer;

            const signature = await crypto.subtle.sign(
              { name: 'ECDSA', hash },
              ck,
              dataBuffer
            );

            return #{Result.Ok}({
              signature: Array.from(new Uint8Array(signature)),
              algorithm: "ECDSA-" + hash
            });
          } catch (error) {
            return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
          }
        })()
        `
    }
  }

  /*
  Sign data with ECDSA using SHA-256 (default).

    case await Crypto.Sign.ecdsaDefault([1, 2, 3], privateKey) {
      Ok(signature) => dbg "Signed"
      Err(error) => dbg "Signing failed"
    }
  */
  fun ecdsaDefault (
    data : Array(Number),
    privateKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.Signature)) {
    ecdsa(data, privateKey, Crypto.HashAlgorithm.SHA256)
  }

  /*
  Sign a string with ECDSA.

    case await Crypto.Sign.ecdsaString("data", privateKey, Crypto.HashAlgorithm.SHA256) {
      Ok(signature) => dbg "Signed"
      Err(error) => dbg "Signing failed"
    }
  */
  fun ecdsaString (
    data : String,
    privateKey : Crypto.Key,
    hashAlgorithm : Crypto.HashAlgorithm
  ) : Promise(Result(Crypto.Error, Crypto.Signature)) {
    ecdsa(Crypto.Encoding.stringToBytes(data), privateKey, hashAlgorithm)
  }

  /*
  Verify an ECDSA signature.

    case await Crypto.Sign.verifyEcdsa([1, 2, 3], signature, publicKey, Crypto.HashAlgorithm.SHA256) {
      Ok(valid) => dbg valid ? "Valid" : "Invalid"
      Err(error) => dbg "Verification failed"
    }
  */
  fun verifyEcdsa (
    data : Array(Number),
    signature : Crypto.Signature,
    publicKey : Crypto.Key,
    hashAlgorithm : Crypto.HashAlgorithm
  ) : Promise(Result(Crypto.Error, Bool)) {
    case Crypto.Key.Internal.publicToObject(publicKey) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Expected public key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const hash = #{Crypto.Hash.algorithmName(hashAlgorithm)};
            const dataBuffer = new Uint8Array(#{data}).buffer;
            const signatureBuffer = new Uint8Array(#{signature.signature}).buffer;

            const isValid = await crypto.subtle.verify(
              { name: 'ECDSA', hash },
              ck,
              signatureBuffer,
              dataBuffer
            );

            return #{Result.Ok(`isValid`)};
          } catch (error) {
            return #{Result.Err(Crypto.Error.VerificationFailed)};
          }
        })()
        `
    }
  }

  /*
  Verify ECDSA signature with SHA-256 (default).

    case await Crypto.Sign.verifyEcdsaDefault([1, 2, 3], signature, publicKey) {
      Ok(valid) => dbg valid ? "Valid" : "Invalid"
      Err(error) => dbg "Verification failed"
    }
  */
  fun verifyEcdsaDefault (
    data : Array(Number),
    signature : Crypto.Signature,
    publicKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Bool)) {
    verifyEcdsa(data, signature, publicKey, Crypto.HashAlgorithm.SHA256)
  }

  /*
  Sign data with RSA-PSS.

    case await Crypto.Sign.rsaPss([1, 2, 3], privateKey, Crypto.HashAlgorithm.SHA256) {
      Ok(signature) => dbg "Signed"
      Err(error) => dbg "Signing failed"
    }
  */
  fun rsaPss (
    data : Array(Number),
    privateKey : Crypto.Key,
    hashAlgorithm : Crypto.HashAlgorithm
  ) : Promise(Result(Crypto.Error, Crypto.Signature)) {
    case Crypto.Key.Internal.privateToObject(privateKey) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Expected private key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const hash = #{Crypto.Hash.algorithmName(hashAlgorithm)};
            const dataBuffer = new Uint8Array(#{data}).buffer;

            // Salt length equals hash length
            let saltLength;
            switch (hash) {
              case 'SHA-1': saltLength = 20; break;
              case 'SHA-256': saltLength = 32; break;
              case 'SHA-384': saltLength = 48; break;
              case 'SHA-512': saltLength = 64; break;
              default: saltLength = 32;
            }

            const signature = await crypto.subtle.sign(
              { name: 'RSA-PSS', saltLength },
              ck,
              dataBuffer
            );

            return #{Result.Ok}({
              signature: Array.from(new Uint8Array(signature)),
              algorithm: "RSA-PSS-" + hash
            });
          } catch (error) {
            return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
          }
        })()
        `
    }
  }

  /*
  Sign data with RSA-PSS using SHA-256 (default).

    case await Crypto.Sign.rsaPssDefault([1, 2, 3], privateKey) {
      Ok(signature) => dbg "Signed"
      Err(error) => dbg "Signing failed"
    }
  */
  fun rsaPssDefault (
    data : Array(Number),
    privateKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.Signature)) {
    rsaPss(data, privateKey, Crypto.HashAlgorithm.SHA256)
  }

  /*
  Sign a string with RSA-PSS.

    case await Crypto.Sign.rsaPssString("data", privateKey, Crypto.HashAlgorithm.SHA256) {
      Ok(signature) => dbg "Signed"
      Err(error) => dbg "Signing failed"
    }
  */
  fun rsaPssString (
    data : String,
    privateKey : Crypto.Key,
    hashAlgorithm : Crypto.HashAlgorithm
  ) : Promise(Result(Crypto.Error, Crypto.Signature)) {
    rsaPss(Crypto.Encoding.stringToBytes(data), privateKey, hashAlgorithm)
  }

  /*
  Verify an RSA-PSS signature.

    case await Crypto.Sign.verifyRsaPss([1, 2, 3], signature, publicKey, Crypto.HashAlgorithm.SHA256) {
      Ok(valid) => dbg valid ? "Valid" : "Invalid"
      Err(error) => dbg "Verification failed"
    }
  */
  fun verifyRsaPss (
    data : Array(Number),
    signature : Crypto.Signature,
    publicKey : Crypto.Key,
    hashAlgorithm : Crypto.HashAlgorithm
  ) : Promise(Result(Crypto.Error, Bool)) {
    case Crypto.Key.Internal.publicToObject(publicKey) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Expected public key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const hash = #{Crypto.Hash.algorithmName(hashAlgorithm)};
            const dataBuffer = new Uint8Array(#{data}).buffer;
            const signatureBuffer = new Uint8Array(#{signature.signature}).buffer;

            let saltLength;
            switch (hash) {
              case 'SHA-1': saltLength = 20; break;
              case 'SHA-256': saltLength = 32; break;
              case 'SHA-384': saltLength = 48; break;
              case 'SHA-512': saltLength = 64; break;
              default: saltLength = 32;
            }

            const isValid = await crypto.subtle.verify(
              { name: 'RSA-PSS', saltLength },
              ck,
              signatureBuffer,
              dataBuffer
            );

            return #{Result.Ok(`isValid`)};
          } catch (error) {
            return #{Result.Err(Crypto.Error.VerificationFailed)};
          }
        })()
        `
    }
  }

  /*
  Verify RSA-PSS signature with SHA-256 (default).

    case await Crypto.Sign.verifyRsaPssDefault([1, 2, 3], signature, publicKey) {
      Ok(valid) => dbg valid ? "Valid" : "Invalid"
      Err(error) => dbg "Verification failed"
    }
  */
  fun verifyRsaPssDefault (
    data : Array(Number),
    signature : Crypto.Signature,
    publicKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Bool)) {
    verifyRsaPss(data, signature, publicKey, Crypto.HashAlgorithm.SHA256)
  }

  /*
  Sign data with RSASSA-PKCS1-v1_5.

    case await Crypto.Sign.rsassa([1, 2, 3], privateKey) {
      Ok(signature) => dbg "Signed"
      Err(error) => dbg "Signing failed"
    }
  */
  fun rsassa (
    data : Array(Number),
    privateKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.Signature)) {
    case Crypto.Key.Internal.privateToObject(privateKey) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Expected private key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const dataBuffer = new Uint8Array(#{data}).buffer;

            const signature = await crypto.subtle.sign(
              'RSASSA-PKCS1-v1_5',
              ck,
              dataBuffer
            );

            return #{Result.Ok}({
              signature: Array.from(new Uint8Array(signature)),
              algorithm: "RSASSA-PKCS1-v1_5"
            });
          } catch (error) {
            return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
          }
        })()
        `
    }
  }

  /*
  Sign a string with RSASSA-PKCS1-v1_5.

    case await Crypto.Sign.rsassaString("data", privateKey) {
      Ok(signature) => dbg "Signed"
      Err(error) => dbg "Signing failed"
    }
  */
  fun rsassaString (
    data : String,
    privateKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.Signature)) {
    rsassa(Crypto.Encoding.stringToBytes(data), privateKey)
  }

  /*
  Verify an RSASSA-PKCS1-v1_5 signature.

    case await Crypto.Sign.verifyRsassa([1, 2, 3], signature, publicKey) {
      Ok(valid) => dbg valid ? "Valid" : "Invalid"
      Err(error) => dbg "Verification failed"
    }
  */
  fun verifyRsassa (
    data : Array(Number),
    signature : Crypto.Signature,
    publicKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Bool)) {
    case Crypto.Key.Internal.publicToObject(publicKey) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Expected public key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const dataBuffer = new Uint8Array(#{data}).buffer;
            const signatureBuffer = new Uint8Array(#{signature.signature}).buffer;

            const isValid = await crypto.subtle.verify(
              'RSASSA-PKCS1-v1_5',
              ck,
              signatureBuffer,
              dataBuffer
            );

            return #{Result.Ok(`isValid`)};
          } catch (error) {
            return #{Result.Err(Crypto.Error.VerificationFailed)};
          }
        })()
        `
    }
  }

  /*
  Convenience function to sign with auto-detected key type.

    case await Crypto.Sign.sign([1, 2, 3], privateKey) {
      Ok(signature) => dbg "Signed"
      Err(error) => dbg "Signing failed"
    }
  */
  fun sign (
    data : Array(Number),
    privateKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.Signature)) {
    case Crypto.Key.Internal.privateToObject(privateKey) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Expected private key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const algorithm = ck.algorithm.name;
            const dataBuffer = new Uint8Array(#{data}).buffer;

            let signParams;
            let algName;

            if (algorithm === 'ECDSA') {
              signParams = { name: 'ECDSA', hash: 'SHA-256' };
              algName = 'ECDSA-SHA-256';
            } else if (algorithm === 'RSA-PSS') {
              signParams = { name: 'RSA-PSS', saltLength: 32 };
              algName = 'RSA-PSS-SHA-256';
            } else if (algorithm === 'RSASSA-PKCS1-v1_5') {
              signParams = 'RSASSA-PKCS1-v1_5';
              algName = 'RSASSA-PKCS1-v1_5';
            } else {
              return #{Result.Err(Crypto.Error.InvalidAlgorithm("Unsupported signing algorithm"))};
            }

            const signature = await crypto.subtle.sign(signParams, ck, dataBuffer);

            return #{Result.Ok}({
              signature: Array.from(new Uint8Array(signature)),
              algorithm: algName
            });
          } catch (error) {
            return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
          }
        })()
        `
    }
  }

  /*
  Convenience function to verify with auto-detected key type.

    case await Crypto.Sign.verify([1, 2, 3], signature, publicKey) {
      Ok(valid) => dbg valid ? "Valid" : "Invalid"
      Err(error) => dbg "Verification failed"
    }
  */
  fun verify (
    data : Array(Number),
    signature : Crypto.Signature,
    publicKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Bool)) {
    case Crypto.Key.Internal.publicToObject(publicKey) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Expected public key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const algorithm = ck.algorithm.name;
            const dataBuffer = new Uint8Array(#{data}).buffer;
            const signatureBuffer = new Uint8Array(#{signature.signature}).buffer;

            let verifyParams;

            if (algorithm === 'ECDSA') {
              verifyParams = { name: 'ECDSA', hash: 'SHA-256' };
            } else if (algorithm === 'RSA-PSS') {
              verifyParams = { name: 'RSA-PSS', saltLength: 32 };
            } else if (algorithm === 'RSASSA-PKCS1-v1_5') {
              verifyParams = 'RSASSA-PKCS1-v1_5';
            } else {
              return #{Result.Err(Crypto.Error.InvalidAlgorithm("Unsupported verification algorithm"))};
            }

            const isValid = await crypto.subtle.verify(
              verifyParams,
              ck,
              signatureBuffer,
              dataBuffer
            );

            return #{Result.Ok(`isValid`)};
          } catch (error) {
            return #{Result.Err(Crypto.Error.VerificationFailed)};
          }
        })()
        `
    }
  }

  /*
  Sign a string (auto-detect algorithm).

    case await Crypto.Sign.signString("data", privateKey) {
      Ok(signature) => dbg "Signed"
      Err(error) => dbg "Signing failed"
    }
  */
  fun signString (
    data : String,
    privateKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.Signature)) {
    sign(Crypto.Encoding.stringToBytes(data), privateKey)
  }

  /*
  Verify a string (auto-detect algorithm).

    case await Crypto.Sign.verifyString("data", signature, publicKey) {
      Ok(valid) => dbg valid ? "Valid" : "Invalid"
      Err(error) => dbg "Verification failed"
    }
  */
  fun verifyString (
    data : String,
    signature : Crypto.Signature,
    publicKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Bool)) {
    verify(Crypto.Encoding.stringToBytes(data), signature, publicKey)
  }
}
