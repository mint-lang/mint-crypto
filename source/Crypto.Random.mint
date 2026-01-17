/*
Cryptographically secure random number generation using Web Crypto API.
*/
module Crypto.Random {
  /*
  Generate random bytes using crypto.getRandomValues().

    let randomBytes = Crypto.Random.bytes(16)
    dbg randomBytes
  */
  fun bytes (length : Number) : Array(Number) {
    `
    (() => {
      const array = new Uint8Array(#{length});
      crypto.getRandomValues(array);
      return Array.from(array);
    })()
    `
  }

  /*
  Generate random bytes as a hex string.

    let hex = Crypto.Random.hex(16)
    dbg hex
  */
  fun hex (byteLength : Number) : String {
    Crypto.Encoding.toHex(bytes(byteLength))
  }

  /*
  Generate random bytes as a base64 string.

    let base64 = Crypto.Random.base64(16)
    dbg base64
  */
  fun base64 (byteLength : Number) : String {
    Crypto.Encoding.toBase64(bytes(byteLength))
  }

  /*
  Generate random bytes as a base64url string.

    let base64url = Crypto.Random.base64Url(16)
    dbg base64url
  */
  fun base64Url (byteLength : Number) : String {
    Crypto.Encoding.toBase64Url(bytes(byteLength))
  }

  /*
  Generate a random UUID v4.

    let uuid = Crypto.Random.uuid
    dbg uuid
  */
  fun uuid : String {
    `crypto.randomUUID()`
  }

  /*
  Generate a random integer between min (inclusive) and max (exclusive).

    let randomInt = Crypto.Random.int(0, 100)
    dbg randomInt
  */
  fun int (min : Number, max : Number) : Number {
    `
    (() => {
      const range = #{max} - #{min};
      const bytesNeeded = Math.ceil(Math.log2(range) / 8) || 1;
      const maxValid = Math.pow(256, bytesNeeded);
      const cutoff = maxValid - (maxValid % range);

      let value;
      do {
        const array = new Uint8Array(bytesNeeded);
        crypto.getRandomValues(array);
        value = 0;
        for (let i = 0; i < bytesNeeded; i++) {
          value = (value << 8) | array[i];
        }
      } while (value >= cutoff);

      return #{min} + (value % range);
    })()
    `
  }

  /*
  Generate a random BigInt with the specified number of bits.

    let bigRandom = Crypto.Random.bigInt(256)
    dbg bigRandom
  */
  fun bigInt (bits : Number) : String {
    `
    (() => {
      const byteLength = Math.ceil(#{bits} / 8);
      const array = new Uint8Array(byteLength);
      crypto.getRandomValues(array);

      // Mask extra bits in the first byte
      const extraBits = byteLength * 8 - #{bits};
      if (extraBits > 0) {
        array[0] &= (1 << (8 - extraBits)) - 1;
      }

      let hex = '';
      for (let i = 0; i < array.length; i++) {
        hex += array[i].toString(16).padStart(2, '0');
      }
      return BigInt('0x' + hex).toString();
    })()
    `
  }

  /*
  Fill a Uint8Array with random values (returns the same array).

    let uint8Array = new Uint8Array(16)
    Crypto.Random.fillArray(uint8Array)
  */
  fun fillArray (array : Object) : Object {
    `
    (() => {
      crypto.getRandomValues(#{array});
      return #{array};
    })()
    `
  }
}
