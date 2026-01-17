/*
Key generation, import, export, wrap, and unwrap operations.
*/
module Crypto.Key {
  /*
  Generate a symmetric AES key.

    case await Crypto.Key.generateSymmetric(Crypto.SymmetricAlgorithm.AesGcm256) {
      Ok(key) => dbg "Key generated"
      Err(error) => dbg "Generation failed"
    }
  */
  fun generateSymmetric (
    algorithm : Crypto.SymmetricAlgorithm
  ) : Promise(Result(Crypto.Error, Crypto.Key)) {
    `
    (async () => {
      try {
        let name, length;

        switch (#{
          case algorithm {
            Crypto.SymmetricAlgorithm.AesGcm256 => "AesGcm256"
            Crypto.SymmetricAlgorithm.AesGcm128 => "AesGcm128"
            Crypto.SymmetricAlgorithm.AesCbc256 => "AesCbc256"
            Crypto.SymmetricAlgorithm.AesCbc128 => "AesCbc128"
            Crypto.SymmetricAlgorithm.AesCtr256 => "AesCtr256"
            Crypto.SymmetricAlgorithm.AesCtr128 => "AesCtr128"
          }
        }) {
          case 'AesGcm256': name = 'AES-GCM'; length = 256; break;
          case 'AesGcm128': name = 'AES-GCM'; length = 128; break;
          case 'AesCbc256': name = 'AES-CBC'; length = 256; break;
          case 'AesCbc128': name = 'AES-CBC'; length = 128; break;
          case 'AesCtr256': name = 'AES-CTR'; length = 256; break;
          case 'AesCtr128': name = 'AES-CTR'; length = 128; break;
        }

        const key = await crypto.subtle.generateKey(
          { name, length },
          true,
          ['encrypt', 'decrypt']
        );

        return #{Result.Ok(Crypto.Key.Symmetric(`key`))};
      } catch (error) {
        return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Generate AES-256-GCM key (default).

    case await Crypto.Key.generateAesGcm {
      Ok(key) => dbg "Key generated"
      Err(error) => dbg "Generation failed"
    }
  */
  fun generateAesGcm : Promise(Result(Crypto.Error, Crypto.Key)) {
    generateSymmetric(Crypto.SymmetricAlgorithm.AesGcm256)
  }

  /*
  Generate RSA key pair for encryption (RSA-OAEP).

    case await Crypto.Key.generateRsaEncryption(2048) {
      Ok(keyPair) => dbg "Key pair generated"
      Err(error) => dbg "Generation failed"
    }
  */
  fun generateRsaEncryption (
    modulusLength : Number
  ) : Promise(Result(Crypto.Error, Crypto.KeyPair)) {
    `
    (async () => {
      try {
        const keyPair = await crypto.subtle.generateKey(
          {
            name: 'RSA-OAEP',
            modulusLength: #{modulusLength},
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: 'SHA-256'
          },
          true,
          ['encrypt', 'decrypt']
        );

        const pubKey = #{Crypto.Key.PublicKey(`keyPair.publicKey`)};
        const privKey = #{Crypto.Key.PrivateKey(`keyPair.privateKey`)};
        return #{Result.Ok}({ publicKey: pubKey, privateKey: privKey });
      } catch (error) {
        return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Generate RSA-2048 key pair for encryption (default).

    case await Crypto.Key.generateRsaEncryption2048 {
      Ok(keyPair) => dbg "Key pair generated"
      Err(error) => dbg "Generation failed"
    }
  */
  fun generateRsaEncryption2048 : Promise(Result(Crypto.Error, Crypto.KeyPair)) {
    generateRsaEncryption(2048)
  }

  /*
  Generate RSA key pair for signing (RSA-PSS).

    case await Crypto.Key.generateRsaPss(2048) {
      Ok(keyPair) => dbg "Key pair generated"
      Err(error) => dbg "Generation failed"
    }
  */
  fun generateRsaPss (
    modulusLength : Number
  ) : Promise(Result(Crypto.Error, Crypto.KeyPair)) {
    `
    (async () => {
      try {
        const keyPair = await crypto.subtle.generateKey(
          {
            name: 'RSA-PSS',
            modulusLength: #{modulusLength},
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: 'SHA-256'
          },
          true,
          ['sign', 'verify']
        );

        const pubKey = #{Crypto.Key.PublicKey(`keyPair.publicKey`)};
        const privKey = #{Crypto.Key.PrivateKey(`keyPair.privateKey`)};
        return #{Result.Ok}({ publicKey: pubKey, privateKey: privKey });
      } catch (error) {
        return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Generate RSA key pair for signing (RSASSA-PKCS1-v1_5).

    case await Crypto.Key.generateRsassa(2048) {
      Ok(keyPair) => dbg "Key pair generated"
      Err(error) => dbg "Generation failed"
    }
  */
  fun generateRsassa (
    modulusLength : Number
  ) : Promise(Result(Crypto.Error, Crypto.KeyPair)) {
    `
    (async () => {
      try {
        const keyPair = await crypto.subtle.generateKey(
          {
            name: 'RSASSA-PKCS1-v1_5',
            modulusLength: #{modulusLength},
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: 'SHA-256'
          },
          true,
          ['sign', 'verify']
        );

        const pubKey = #{Crypto.Key.PublicKey(`keyPair.publicKey`)};
        const privKey = #{Crypto.Key.PrivateKey(`keyPair.privateKey`)};
        return #{Result.Ok}({ publicKey: pubKey, privateKey: privKey });
      } catch (error) {
        return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Generate ECDSA key pair for signing.

    case await Crypto.Key.generateEcdsa(Crypto.Curve.P256) {
      Ok(keyPair) => dbg "Key pair generated"
      Err(error) => dbg "Generation failed"
    }
  */
  fun generateEcdsa (
    curve : Crypto.Curve
  ) : Promise(Result(Crypto.Error, Crypto.KeyPair)) {
    `
    (async () => {
      try {
        const namedCurve = #{Crypto.Derive.curveName(curve)};

        const keyPair = await crypto.subtle.generateKey(
          { name: 'ECDSA', namedCurve },
          true,
          ['sign', 'verify']
        );

        const pubKey = #{Crypto.Key.PublicKey(`keyPair.publicKey`)};
        const privKey = #{Crypto.Key.PrivateKey(`keyPair.privateKey`)};
        return #{Result.Ok}({ publicKey: pubKey, privateKey: privKey });
      } catch (error) {
        return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Generate ECDSA P-256 key pair (default).

    case await Crypto.Key.generateEcdsaP256 {
      Ok(keyPair) => dbg "Key pair generated"
      Err(error) => dbg "Generation failed"
    }
  */
  fun generateEcdsaP256 : Promise(Result(Crypto.Error, Crypto.KeyPair)) {
    generateEcdsa(Crypto.Curve.P256)
  }

  /*
  Generate ECDH key pair for key agreement.

    case await Crypto.Key.generateEcdh(Crypto.Curve.P256) {
      Ok(keyPair) => dbg "Key pair generated"
      Err(error) => dbg "Generation failed"
    }
  */
  fun generateEcdh (
    curve : Crypto.Curve
  ) : Promise(Result(Crypto.Error, Crypto.KeyPair)) {
    `
    (async () => {
      try {
        const namedCurve = #{Crypto.Derive.curveName(curve)};

        const keyPair = await crypto.subtle.generateKey(
          { name: 'ECDH', namedCurve },
          true,
          ['deriveKey', 'deriveBits']
        );

        const pubKey = #{Crypto.Key.PublicKey(`keyPair.publicKey`)};
        const privKey = #{Crypto.Key.PrivateKey(`keyPair.privateKey`)};
        return #{Result.Ok}({ publicKey: pubKey, privateKey: privKey });
      } catch (error) {
        return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Generate ECDH P-256 key pair (default).

    case await Crypto.Key.generateEcdhP256 {
      Ok(keyPair) => dbg "Key pair generated"
      Err(error) => dbg "Generation failed"
    }
  */
  fun generateEcdhP256 : Promise(Result(Crypto.Error, Crypto.KeyPair)) {
    generateEcdh(Crypto.Curve.P256)
  }

  /*
  Generate HMAC key.

    case await Crypto.Key.generateHmac(Crypto.HashAlgorithm.SHA256) {
      Ok(key) => dbg "Key generated"
      Err(error) => dbg "Generation failed"
    }
  */
  fun generateHmac (
    hashAlgorithm : Crypto.HashAlgorithm
  ) : Promise(Result(Crypto.Error, Crypto.Key)) {
    `
    (async () => {
      try {
        const hash = #{Crypto.Hash.algorithmName(hashAlgorithm)};

        const key = await crypto.subtle.generateKey(
          { name: 'HMAC', hash },
          true,
          ['sign', 'verify']
        );

        return #{Result.Ok(Crypto.Key.Symmetric(`key`))};
      } catch (error) {
        return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Import a raw symmetric key.

    case await Crypto.Key.importRaw([1, 2, 3, 4, 5], Crypto.SymmetricAlgorithm.AesGcm256) {
      Ok(key) => dbg "Key imported"
      Err(error) => dbg "Import failed"
    }
  */
  fun importRaw (
    keyData : Array(Number),
    algorithm : Crypto.SymmetricAlgorithm
  ) : Promise(Result(Crypto.Error, Crypto.Key)) {
    `
    (async () => {
      try {
        let name;
        switch (#{
          case algorithm {
            Crypto.SymmetricAlgorithm.AesGcm256 => "AesGcm"
            Crypto.SymmetricAlgorithm.AesGcm128 => "AesGcm"
            Crypto.SymmetricAlgorithm.AesCbc256 => "AesCbc"
            Crypto.SymmetricAlgorithm.AesCbc128 => "AesCbc"
            Crypto.SymmetricAlgorithm.AesCtr256 => "AesCtr"
            Crypto.SymmetricAlgorithm.AesCtr128 => "AesCtr"
          }
        }) {
          case 'AesGcm': name = 'AES-GCM'; break;
          case 'AesCbc': name = 'AES-CBC'; break;
          case 'AesCtr': name = 'AES-CTR'; break;
        }

        const buffer = new Uint8Array(#{keyData}).buffer;

        const key = await crypto.subtle.importKey(
          'raw',
          buffer,
          { name },
          true,
          ['encrypt', 'decrypt']
        );

        return #{Result.Ok(Crypto.Key.Symmetric(`key`))};
      } catch (error) {
        return #{Result.Err(Crypto.Error.InvalidKey(`error.message`))};
      }
    })()
    `
  }

  /*
  Import a PKCS8 private key.

    case await Crypto.Key.importPkcs8(keyData, Crypto.AsymmetricAlgorithm.EcdsaP256) {
      Ok(key) => dbg "Key imported"
      Err(error) => dbg "Import failed"
    }
  */
  fun importPkcs8 (
    keyData : Array(Number),
    algorithm : Crypto.AsymmetricAlgorithm
  ) : Promise(Result(Crypto.Error, Crypto.Key)) {
    `
    (async () => {
      try {
        const buffer = new Uint8Array(#{keyData}).buffer;
        let alg, usages;

        switch (#{
          case algorithm {
            Crypto.AsymmetricAlgorithm.RsaOaep2048 => "RsaOaep"
            Crypto.AsymmetricAlgorithm.RsaOaep4096 => "RsaOaep"
            Crypto.AsymmetricAlgorithm.RsaPss2048 => "RsaPss"
            Crypto.AsymmetricAlgorithm.RsaPss4096 => "RsaPss"
            Crypto.AsymmetricAlgorithm.RsassaPkcs12048 => "Rsassa"
            Crypto.AsymmetricAlgorithm.EcdsaP256 => "EcdsaP256"
            Crypto.AsymmetricAlgorithm.EcdsaP384 => "EcdsaP384"
            Crypto.AsymmetricAlgorithm.EcdsaP521 => "EcdsaP521"
            Crypto.AsymmetricAlgorithm.EcdhP256 => "EcdhP256"
            Crypto.AsymmetricAlgorithm.EcdhP384 => "EcdhP384"
            Crypto.AsymmetricAlgorithm.EcdhP521 => "EcdhP521"
          }
        }) {
          case 'RsaOaep':
            alg = { name: 'RSA-OAEP', hash: 'SHA-256' };
            usages = ['decrypt'];
            break;
          case 'RsaPss':
            alg = { name: 'RSA-PSS', hash: 'SHA-256' };
            usages = ['sign'];
            break;
          case 'Rsassa':
            alg = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
            usages = ['sign'];
            break;
          case 'EcdsaP256':
            alg = { name: 'ECDSA', namedCurve: 'P-256' };
            usages = ['sign'];
            break;
          case 'EcdsaP384':
            alg = { name: 'ECDSA', namedCurve: 'P-384' };
            usages = ['sign'];
            break;
          case 'EcdsaP521':
            alg = { name: 'ECDSA', namedCurve: 'P-521' };
            usages = ['sign'];
            break;
          case 'EcdhP256':
            alg = { name: 'ECDH', namedCurve: 'P-256' };
            usages = ['deriveKey', 'deriveBits'];
            break;
          case 'EcdhP384':
            alg = { name: 'ECDH', namedCurve: 'P-384' };
            usages = ['deriveKey', 'deriveBits'];
            break;
          case 'EcdhP521':
            alg = { name: 'ECDH', namedCurve: 'P-521' };
            usages = ['deriveKey', 'deriveBits'];
            break;
        }

        const key = await crypto.subtle.importKey('pkcs8', buffer, alg, true, usages);
        return #{Result.Ok(Crypto.Key.PrivateKey(`key`))};
      } catch (error) {
        return #{Result.Err(Crypto.Error.InvalidKey(`error.message`))};
      }
    })()
    `
  }

  /*
  Import a SPKI public key.

    case await Crypto.Key.importSpki(keyData, Crypto.AsymmetricAlgorithm.EcdsaP256) {
      Ok(key) => dbg "Key imported"
      Err(error) => dbg "Import failed"
    }
  */
  fun importSpki (
    keyData : Array(Number),
    algorithm : Crypto.AsymmetricAlgorithm
  ) : Promise(Result(Crypto.Error, Crypto.Key)) {
    `
    (async () => {
      try {
        const buffer = new Uint8Array(#{keyData}).buffer;
        let alg, usages;

        switch (#{
          case algorithm {
            Crypto.AsymmetricAlgorithm.RsaOaep2048 => "RsaOaep"
            Crypto.AsymmetricAlgorithm.RsaOaep4096 => "RsaOaep"
            Crypto.AsymmetricAlgorithm.RsaPss2048 => "RsaPss"
            Crypto.AsymmetricAlgorithm.RsaPss4096 => "RsaPss"
            Crypto.AsymmetricAlgorithm.RsassaPkcs12048 => "Rsassa"
            Crypto.AsymmetricAlgorithm.EcdsaP256 => "EcdsaP256"
            Crypto.AsymmetricAlgorithm.EcdsaP384 => "EcdsaP384"
            Crypto.AsymmetricAlgorithm.EcdsaP521 => "EcdsaP521"
            Crypto.AsymmetricAlgorithm.EcdhP256 => "EcdhP256"
            Crypto.AsymmetricAlgorithm.EcdhP384 => "EcdhP384"
            Crypto.AsymmetricAlgorithm.EcdhP521 => "EcdhP521"
          }
        }) {
          case 'RsaOaep':
            alg = { name: 'RSA-OAEP', hash: 'SHA-256' };
            usages = ['encrypt'];
            break;
          case 'RsaPss':
            alg = { name: 'RSA-PSS', hash: 'SHA-256' };
            usages = ['verify'];
            break;
          case 'Rsassa':
            alg = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
            usages = ['verify'];
            break;
          case 'EcdsaP256':
            alg = { name: 'ECDSA', namedCurve: 'P-256' };
            usages = ['verify'];
            break;
          case 'EcdsaP384':
            alg = { name: 'ECDSA', namedCurve: 'P-384' };
            usages = ['verify'];
            break;
          case 'EcdsaP521':
            alg = { name: 'ECDSA', namedCurve: 'P-521' };
            usages = ['verify'];
            break;
          case 'EcdhP256':
            alg = { name: 'ECDH', namedCurve: 'P-256' };
            usages = [];
            break;
          case 'EcdhP384':
            alg = { name: 'ECDH', namedCurve: 'P-384' };
            usages = [];
            break;
          case 'EcdhP521':
            alg = { name: 'ECDH', namedCurve: 'P-521' };
            usages = [];
            break;
        }

        const key = await crypto.subtle.importKey('spki', buffer, alg, true, usages);
        return #{Result.Ok(Crypto.Key.PublicKey(`key`))};
      } catch (error) {
        return #{Result.Err(Crypto.Error.InvalidKey(`error.message`))};
      }
    })()
    `
  }

  /*
  Import a JWK key.

    case await Crypto.Key.importJwk(jwkObject) {
      Ok(key) => dbg "Key imported"
      Err(error) => dbg "Import failed"
    }
  */
  fun importJwk (
    jwk : Object
  ) : Promise(Result(Crypto.Error, Crypto.Key)) {
    `
    (async () => {
      try {
        const j = #{jwk};
        let alg, usages, keyType;

        // Determine algorithm and usages from JWK
        if (j.kty === 'oct') {
          // Symmetric key
          alg = { name: j.alg?.includes('GCM') ? 'AES-GCM' : (j.alg?.includes('CBC') ? 'AES-CBC' : 'AES-GCM') };
          usages = ['encrypt', 'decrypt'];
          keyType = 'symmetric';
        } else if (j.kty === 'RSA') {
          if (j.alg?.includes('OAEP') || j.key_ops?.includes('encrypt') || j.key_ops?.includes('decrypt')) {
            alg = { name: 'RSA-OAEP', hash: 'SHA-256' };
            usages = j.d ? ['decrypt'] : ['encrypt'];
          } else if (j.alg?.includes('PS') || j.key_ops?.includes('sign')) {
            alg = { name: 'RSA-PSS', hash: 'SHA-256' };
            usages = j.d ? ['sign'] : ['verify'];
          } else {
            alg = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
            usages = j.d ? ['sign'] : ['verify'];
          }
          keyType = j.d ? 'private' : 'public';
        } else if (j.kty === 'EC') {
          const curve = j.crv || 'P-256';
          if (j.key_ops?.includes('deriveKey') || j.key_ops?.includes('deriveBits')) {
            alg = { name: 'ECDH', namedCurve: curve };
            usages = j.d ? ['deriveKey', 'deriveBits'] : [];
          } else {
            alg = { name: 'ECDSA', namedCurve: curve };
            usages = j.d ? ['sign'] : ['verify'];
          }
          keyType = j.d ? 'private' : 'public';
        } else {
          return #{Result.Err(Crypto.Error.InvalidKey("Unsupported key type"))};
        }

        const key = await crypto.subtle.importKey('jwk', j, alg, true, usages);

        if (keyType === 'symmetric') {
          return #{Result.Ok(Crypto.Key.Symmetric(`key`))};
        } else if (keyType === 'private') {
          return #{Result.Ok(Crypto.Key.PrivateKey(`key`))};
        } else {
          return #{Result.Ok(Crypto.Key.PublicKey(`key`))};
        }
      } catch (error) {
        return #{Result.Err(Crypto.Error.InvalidKey(`error.message`))};
      }
    })()
    `
  }

  /*
  Export a key in raw format (symmetric keys only).

    case await Crypto.Key.exportRaw(key) {
      Ok(keyData) => dbg keyData
      Err(error) => dbg "Export failed"
    }
  */
  fun exportRaw (key : Crypto.Key) : Promise(Result(Crypto.Error, Array(Number))) {
    case Crypto.Key.Internal.symmetricToObject(key) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Only symmetric keys can be exported as raw")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const buffer = await crypto.subtle.exportKey('raw', ck);
            return #{Result.Ok(Crypto.Encoding.arrayBufferToArray(`buffer`))};
          } catch (error) {
            return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
          }
        })()
        `
    }
  }

  /*
  Export a private key in PKCS8 format.

    case await Crypto.Key.exportPkcs8(privateKey) {
      Ok(keyData) => dbg keyData
      Err(error) => dbg "Export failed"
    }
  */
  fun exportPkcs8 (key : Crypto.Key) : Promise(Result(Crypto.Error, Array(Number))) {
    case Crypto.Key.Internal.privateToObject(key) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Only private keys can be exported as PKCS8")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const buffer = await crypto.subtle.exportKey('pkcs8', ck);
            return #{Result.Ok(Crypto.Encoding.arrayBufferToArray(`buffer`))};
          } catch (error) {
            return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
          }
        })()
        `
    }
  }

  /*
  Export a public key in SPKI format.

    case await Crypto.Key.exportSpki(publicKey) {
      Ok(keyData) => dbg keyData
      Err(error) => dbg "Export failed"
    }
  */
  fun exportSpki (key : Crypto.Key) : Promise(Result(Crypto.Error, Array(Number))) {
    case Crypto.Key.Internal.publicToObject(key) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Only public keys can be exported as SPKI")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const buffer = await crypto.subtle.exportKey('spki', ck);
            return #{Result.Ok(Crypto.Encoding.arrayBufferToArray(`buffer`))};
          } catch (error) {
            return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
          }
        })()
        `
    }
  }

  /*
  Export a key in JWK format.

    case await Crypto.Key.exportJwk(key) {
      Ok(jwkObject) => dbg jwkObject
      Err(error) => dbg "Export failed"
    }
  */
  fun exportJwk (key : Crypto.Key) : Promise(Result(Crypto.Error, Object)) {
    case Crypto.Key.Internal.toObject(key) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Invalid key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const jwk = await crypto.subtle.exportKey('jwk', ck);
            return #{Result.Ok(`jwk`)};
          } catch (error) {
            return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
          }
        })()
        `
    }
  }

  /*
  Wrap a key with another key.

    case await Crypto.Key.wrap(keyToWrap, wrappingKey) {
      Ok(wrappedKey) => dbg wrappedKey
      Err(error) => dbg "Wrapping failed"
    }
  */
  fun wrap (
    keyToWrap : Crypto.Key,
    wrappingKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Array(Number))) {
    `
    (async () => {
      try {
        const wrapKey = #{
          case wrappingKey {
            Crypto.Key.Symmetric(k) => `k`
            Crypto.Key.PublicKey(k) => `k`
            => `null`
          }
        };

        const targetKey = #{
          case keyToWrap {
            Crypto.Key.Symmetric(k) => `k`
            Crypto.Key.PrivateKey(k) => `k`
            Crypto.Key.PublicKey(k) => `k`
          }
        };

        if (!wrapKey) {
          return #{Result.Err(Crypto.Error.InvalidKey("Invalid wrapping key"))};
        }

        const algorithm = wrapKey.algorithm.name;
        let wrapParams;

        if (algorithm === 'AES-GCM') {
          const iv = crypto.getRandomValues(new Uint8Array(12));
          wrapParams = { name: 'AES-GCM', iv };
        } else if (algorithm === 'AES-KW') {
          wrapParams = { name: 'AES-KW' };
        } else if (algorithm === 'RSA-OAEP') {
          wrapParams = { name: 'RSA-OAEP' };
        } else {
          return #{Result.Err(Crypto.Error.InvalidAlgorithm("Unsupported wrapping algorithm"))};
        }

        const wrapped = await crypto.subtle.wrapKey(
          'raw',
          targetKey,
          wrapKey,
          wrapParams
        );

        return #{Result.Ok(Crypto.Encoding.arrayBufferToArray(`wrapped`))};
      } catch (error) {
        return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Unwrap a key.

    case await Crypto.Key.unwrap(wrappedKey, unwrappingKey, Crypto.SymmetricAlgorithm.AesGcm256) {
      Ok(key) => dbg "Key unwrapped"
      Err(error) => dbg "Unwrapping failed"
    }
  */
  fun unwrap (
    wrappedKey : Array(Number),
    unwrappingKey : Crypto.Key,
    unwrappedKeyAlgorithm : Crypto.SymmetricAlgorithm
  ) : Promise(Result(Crypto.Error, Crypto.Key)) {
    `
    (async () => {
      try {
        const unwrapKey = #{
          case unwrappingKey {
            Crypto.Key.Symmetric(k) => `k`
            Crypto.Key.PrivateKey(k) => `k`
            => `null`
          }
        };

        if (!unwrapKey) {
          return #{Result.Err(Crypto.Error.InvalidKey("Invalid unwrapping key"))};
        }

        const wrappedBuffer = new Uint8Array(#{wrappedKey}).buffer;
        const algorithm = unwrapKey.algorithm.name;
        let unwrapParams;

        if (algorithm === 'AES-GCM') {
          // Note: IV would need to be provided; this is a simplified implementation
          return #{Result.Err(Crypto.Error.NotSupported("AES-GCM unwrap requires IV"))};
        } else if (algorithm === 'AES-KW') {
          unwrapParams = { name: 'AES-KW' };
        } else if (algorithm === 'RSA-OAEP') {
          unwrapParams = { name: 'RSA-OAEP' };
        } else {
          return #{Result.Err(Crypto.Error.InvalidAlgorithm("Unsupported unwrapping algorithm"))};
        }

        let targetAlgName;
        switch (#{
          case unwrappedKeyAlgorithm {
            Crypto.SymmetricAlgorithm.AesGcm256 => "AesGcm"
            Crypto.SymmetricAlgorithm.AesGcm128 => "AesGcm"
            Crypto.SymmetricAlgorithm.AesCbc256 => "AesCbc"
            Crypto.SymmetricAlgorithm.AesCbc128 => "AesCbc"
            Crypto.SymmetricAlgorithm.AesCtr256 => "AesCtr"
            Crypto.SymmetricAlgorithm.AesCtr128 => "AesCtr"
          }
        }) {
          case 'AesGcm': targetAlgName = 'AES-GCM'; break;
          case 'AesCbc': targetAlgName = 'AES-CBC'; break;
          case 'AesCtr': targetAlgName = 'AES-CTR'; break;
        }

        const key = await crypto.subtle.unwrapKey(
          'raw',
          wrappedBuffer,
          unwrapKey,
          unwrapParams,
          { name: targetAlgName },
          true,
          ['encrypt', 'decrypt']
        );

        return #{Result.Ok(Crypto.Key.Symmetric(`key`))};
      } catch (error) {
        return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
      }
    })()
    `
  }
}
