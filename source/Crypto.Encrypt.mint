/*
Encryption and decryption operations using SubtleCrypto.
*/
module Crypto.Encrypt {
  // IV size for AES-GCM (12 bytes / 96 bits is recommended)
  const GCM_IV_SIZE = 12

  // IV size for AES-CBC (16 bytes / 128 bits)
  const CBC_IV_SIZE = 16

  /*
  Encrypt data with a symmetric key using AES-GCM.

    case await Crypto.Encrypt.withKey([1, 2, 3], key) {
      Ok(encrypted) => dbg "Encrypted successfully"
      Err(error) => dbg "Encryption failed"
    }
  */
  fun withKey (
    data : Array(Number),
    key : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.EncryptedData)) {
    case Crypto.Key.Internal.symmetricToObject(key) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Expected symmetric key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const iv = crypto.getRandomValues(new Uint8Array(#{GCM_IV_SIZE}));
            const plaintext = new Uint8Array(#{data}).buffer;

            const ciphertext = await crypto.subtle.encrypt(
              { name: 'AES-GCM', iv },
              ck,
              plaintext
            );

            return #{Result.Ok}({
              ciphertext: Array.from(new Uint8Array(ciphertext)),
              iv: Array.from(iv),
              tag: #{Nothing},
              algorithm: "AES-GCM"
            });
          } catch (error) {
            return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
          }
        })()
        `
    }
  }

  /*
  Encrypt a string with a symmetric key.

    case await Crypto.Encrypt.stringWithKey("secret", key) {
      Ok(encrypted) => dbg "Encrypted successfully"
      Err(error) => dbg "Encryption failed"
    }
  */
  fun stringWithKey (
    plaintext : String,
    key : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.EncryptedData)) {
    withKey(Crypto.Encoding.stringToBytes(plaintext), key)
  }

  /*
  Decrypt data with a symmetric key.

    case await Crypto.Encrypt.decryptWithKey(encrypted, key) {
      Ok(bytes) => dbg bytes
      Err(error) => dbg "Decryption failed"
    }
  */
  fun decryptWithKey (
    encrypted : Crypto.EncryptedData,
    key : Crypto.Key
  ) : Promise(Result(Crypto.Error, Array(Number))) {
    case Crypto.Key.Internal.symmetricToObject(key) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Expected symmetric key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const ciphertext = new Uint8Array(#{encrypted.ciphertext}).buffer;
            const iv = new Uint8Array(#{encrypted.iv});

            let algorithm;
            if (#{encrypted.algorithm} === 'AES-GCM') {
              algorithm = { name: 'AES-GCM', iv };
            } else if (#{encrypted.algorithm} === 'AES-CBC') {
              algorithm = { name: 'AES-CBC', iv };
            } else {
              return #{Result.Err(Crypto.Error.InvalidAlgorithm("Unsupported algorithm"))};
            }

            const plaintext = await crypto.subtle.decrypt(algorithm, ck, ciphertext);
            return #{Result.Ok(Crypto.Encoding.arrayBufferToArray(`plaintext`))};
          } catch (error) {
            return #{Result.Err(Crypto.Error.DecryptionFailed)};
          }
        })()
        `
    }
  }

  /*
  Decrypt to a string with a symmetric key.

    case await Crypto.Encrypt.decryptStringWithKey(encrypted, key) {
      Ok(plaintext) => dbg plaintext
      Err(error) => dbg "Decryption failed"
    }
  */
  fun decryptStringWithKey (
    encrypted : Crypto.EncryptedData,
    key : Crypto.Key
  ) : Promise(Result(Crypto.Error, String)) {
    case await decryptWithKey(encrypted, key) {
      Ok(bytes) => Crypto.Encoding.bytesToString(bytes)
      Err(error) => Result.Err(error)
    }
  }

  /*
  Encrypt data with a password using PBKDF2 + AES-GCM.

    case await Crypto.Encrypt.withPassword([1, 2, 3], "password", 100000) {
      Ok(encrypted) => dbg "Encrypted successfully"
      Err(error) => dbg "Encryption failed"
    }
  */
  fun withPassword (
    data : Array(Number),
    password : String,
    iterations : Number = Crypto.Derive.DEFAULT_ITERATIONS
  ) : Promise(Result(Crypto.Error, Crypto.PasswordEncryptedData)) {
    `
    (async () => {
      try {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iv = crypto.getRandomValues(new Uint8Array(#{GCM_IV_SIZE}));
        const plaintext = new Uint8Array(#{data}).buffer;

        // Derive key from password
        const passwordBuffer = new TextEncoder().encode(#{password});
        const baseKey = await crypto.subtle.importKey(
          'raw',
          passwordBuffer,
          'PBKDF2',
          false,
          ['deriveKey']
        );

        const derivedKey = await crypto.subtle.deriveKey(
          {
            name: 'PBKDF2',
            salt,
            iterations: #{iterations},
            hash: 'SHA-256'
          },
          baseKey,
          { name: 'AES-GCM', length: 256 },
          false,
          ['encrypt']
        );

        const ciphertext = await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv },
          derivedKey,
          plaintext
        );

        return #{Result.Ok}({
          ciphertext: Array.from(new Uint8Array(ciphertext)),
          iv: Array.from(iv),
          salt: Array.from(salt),
          iterations: #{iterations},
          algorithm: "PBKDF2-AES-GCM"
        });
      } catch (error) {
        return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
      }
    })()
    `
  }

  /*
  Encrypt a string with a password.

    case await Crypto.Encrypt.stringWithPassword("secret", "password", 100000) {
      Ok(encrypted) => dbg "Encrypted successfully"
      Err(error) => dbg "Encryption failed"
    }
  */
  fun stringWithPassword (
    plaintext : String,
    password : String,
    iterations : Number = Crypto.Derive.DEFAULT_ITERATIONS
  ) : Promise(Result(Crypto.Error, Crypto.PasswordEncryptedData)) {
    withPassword(Crypto.Encoding.stringToBytes(plaintext), password, iterations)
  }

  /*
  Decrypt data with a password.

    case await Crypto.Encrypt.decryptWithPassword(encrypted, "password") {
      Ok(bytes) => dbg bytes
      Err(error) => dbg "Decryption failed"
    }
  */
  fun decryptWithPassword (
    encrypted : Crypto.PasswordEncryptedData,
    password : String
  ) : Promise(Result(Crypto.Error, Array(Number))) {
    `
    (async () => {
      try {
        const ciphertext = new Uint8Array(#{encrypted.ciphertext}).buffer;
        const iv = new Uint8Array(#{encrypted.iv});
        const salt = new Uint8Array(#{encrypted.salt});

        // Derive key from password
        const passwordBuffer = new TextEncoder().encode(#{password});
        const baseKey = await crypto.subtle.importKey(
          'raw',
          passwordBuffer,
          'PBKDF2',
          false,
          ['deriveKey']
        );

        const derivedKey = await crypto.subtle.deriveKey(
          {
            name: 'PBKDF2',
            salt,
            iterations: #{encrypted.iterations},
            hash: 'SHA-256'
          },
          baseKey,
          { name: 'AES-GCM', length: 256 },
          false,
          ['decrypt']
        );

        const plaintext = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv },
          derivedKey,
          ciphertext
        );

        return #{Result.Ok(Crypto.Encoding.arrayBufferToArray(`plaintext`))};
      } catch (error) {
        return #{Result.Err(Crypto.Error.DecryptionFailed)};
      }
    })()
    `
  }

  /*
  Decrypt to a string with a password.

    case await Crypto.Encrypt.decryptStringWithPassword(encrypted, "password") {
      Ok(plaintext) => dbg plaintext
      Err(error) => dbg "Decryption failed"
    }
  */
  fun decryptStringWithPassword (
    encrypted : Crypto.PasswordEncryptedData,
    password : String
  ) : Promise(Result(Crypto.Error, String)) {
    case await decryptWithPassword(encrypted, password) {
      Ok(bytes) => Crypto.Encoding.bytesToString(bytes)
      Err(error) => Result.Err(error)
    }
  }

  /*
  Encrypt data with an RSA public key (RSA-OAEP).

    case await Crypto.Encrypt.withPublicKey([1, 2, 3], publicKey) {
      Ok(ciphertext) => dbg ciphertext
      Err(error) => dbg "Encryption failed"
    }
  */
  fun withPublicKey (
    data : Array(Number),
    publicKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Array(Number))) {
    case Crypto.Key.Internal.publicToObject(publicKey) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Expected public key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const plaintext = new Uint8Array(#{data}).buffer;
            const ciphertext = await crypto.subtle.encrypt(
              { name: 'RSA-OAEP' },
              ck,
              plaintext
            );

            return #{Result.Ok(Crypto.Encoding.arrayBufferToArray(`ciphertext`))};
          } catch (error) {
            return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
          }
        })()
        `
    }
  }

  /*
  Encrypt a string with an RSA public key.

    case await Crypto.Encrypt.stringWithPublicKey("secret", publicKey) {
      Ok(ciphertext) => dbg ciphertext
      Err(error) => dbg "Encryption failed"
    }
  */
  fun stringWithPublicKey (
    plaintext : String,
    publicKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Array(Number))) {
    withPublicKey(Crypto.Encoding.stringToBytes(plaintext), publicKey)
  }

  /*
  Decrypt data with an RSA private key (RSA-OAEP).

    case await Crypto.Encrypt.decryptWithPrivateKey(ciphertext, privateKey) {
      Ok(plaintext) => dbg plaintext
      Err(error) => dbg "Decryption failed"
    }
  */
  fun decryptWithPrivateKey (
    ciphertext : Array(Number),
    privateKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, Array(Number))) {
    case Crypto.Key.Internal.privateToObject(privateKey) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Expected private key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const ciphertextBuffer = new Uint8Array(#{ciphertext}).buffer;
            const plaintext = await crypto.subtle.decrypt(
              { name: 'RSA-OAEP' },
              ck,
              ciphertextBuffer
            );

            return #{Result.Ok(Crypto.Encoding.arrayBufferToArray(`plaintext`))};
          } catch (error) {
            return #{Result.Err(Crypto.Error.DecryptionFailed)};
          }
        })()
        `
    }
  }

  /*
  Decrypt to a string with an RSA private key.

    case await Crypto.Encrypt.decryptStringWithPrivateKey(ciphertext, privateKey) {
      Ok(plaintext) => dbg plaintext
      Err(error) => dbg "Decryption failed"
    }
  */
  fun decryptStringWithPrivateKey (
    ciphertext : Array(Number),
    privateKey : Crypto.Key
  ) : Promise(Result(Crypto.Error, String)) {
    case await decryptWithPrivateKey(ciphertext, privateKey) {
      Ok(bytes) => Crypto.Encoding.bytesToString(bytes)
      Err(error) => Result.Err(error)
    }
  }

  /*
  Encrypt with AES-CBC (for compatibility).

    case await Crypto.Encrypt.withKeyCbc([1, 2, 3], key) {
      Ok(encrypted) => dbg "Encrypted successfully"
      Err(error) => dbg "Encryption failed"
    }
  */
  fun withKeyCbc (
    data : Array(Number),
    key : Crypto.Key
  ) : Promise(Result(Crypto.Error, Crypto.EncryptedData)) {
    case Crypto.Key.Internal.symmetricToObject(key) {
      Maybe.Nothing => Promise.resolve(Result.Err(Crypto.Error.InvalidKey("Expected symmetric key")))

      Maybe.Just(cryptoKey) =>
        `
        (async () => {
          try {
            const ck = #{cryptoKey};
            const iv = crypto.getRandomValues(new Uint8Array(#{CBC_IV_SIZE}));
            const plaintext = new Uint8Array(#{data}).buffer;

            const ciphertext = await crypto.subtle.encrypt(
              { name: 'AES-CBC', iv },
              ck,
              plaintext
            );

            return #{Result.Ok}({
              ciphertext: Array.from(new Uint8Array(ciphertext)),
              iv: Array.from(iv),
              tag: #{Nothing},
              algorithm: "AES-CBC"
            });
          } catch (error) {
            return #{Result.Err(Crypto.Error.OperationFailed(`error.message`))};
          }
        })()
        `
    }
  }
}
