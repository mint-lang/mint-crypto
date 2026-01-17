/* Encoding utilities for converting between bytes, hex, base64, and strings. */
module Crypto.Encoding {
  /*
  Convert byte array to hex string.

    Crypto.Encoding.toHex([255, 0, 128])
    // Returns: "ff0080"
  */
  fun toHex (bytes : Array(Number)) : String {
    `#{bytes}.map(b => b.toString(16).padStart(2, '0')).join('')`
  }

  /*
  Convert hex string to byte array.

    case Crypto.Encoding.fromHex("ff0080") {
      Ok(bytes) => dbg bytes  // [255, 0, 128]
      Err(error) => dbg "Invalid hex"
    }
  */
  fun fromHex (hex : String) : Result(Crypto.Error, Array(Number)) {
    `
    (() => {
      const h = #{hex}.replace(/\s/g, '');
      if (h.length % 2 !== 0) {
        return #{Result.Err(Crypto.Error.EncodingError("Hex string must have even length"))};
      }
      if (!/^[0-9a-fA-F]*$/.test(h)) {
        return #{Result.Err(Crypto.Error.EncodingError("Invalid hex characters"))};
      }
      const bytes = [];
      for (let i = 0; i < h.length; i += 2) {
        bytes.push(parseInt(h.substr(i, 2), 16));
      }
      return #{Result.Ok(`bytes`)};
    })()
    `
  }

  /*
  Convert byte array to base64 string.

    Crypto.Encoding.toBase64([72, 101, 108, 108, 111])
    // Returns: "SGVsbG8="
  */
  fun toBase64 (bytes : Array(Number)) : String {
    `
    (() => {
      const uint8 = new Uint8Array(#{bytes});
      let binary = '';
      for (let i = 0; i < uint8.length; i++) {
        binary += String.fromCharCode(uint8[i]);
      }
      return btoa(binary);
    })()
    `
  }

  /*
  Convert base64 string to byte array.

    case Crypto.Encoding.fromBase64("SGVsbG8=") {
      Ok(bytes) => dbg bytes
      Err(error) => dbg "Invalid base64"
    }
  */
  fun fromBase64 (base64 : String) : Result(Crypto.Error, Array(Number)) {
    `
    (() => {
      try {
        const binary = atob(#{base64});
        const bytes = new Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
          bytes[i] = binary.charCodeAt(i);
        }
        return #{Result.Ok(`bytes`)};
      } catch (e) {
        return #{Result.Err(Crypto.Error.EncodingError("Invalid base64 string"))};
      }
    })()
    `
  }

  /*
  Convert byte array to base64url string (URL-safe base64).

    Crypto.Encoding.toBase64Url([72, 101, 108, 108, 111])
    // Returns: "SGVsbG8"
  */
  fun toBase64Url (bytes : Array(Number)) : String {
    `
    (() => {
      const uint8 = new Uint8Array(#{bytes});
      let binary = '';
      for (let i = 0; i < uint8.length; i++) {
        binary += String.fromCharCode(uint8[i]);
      }
      return btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
    })()
    `
  }

  /*
  Convert base64url string to byte array.

    case Crypto.Encoding.fromBase64Url("SGVsbG8") {
      Ok(bytes) => dbg bytes
      Err(error) => dbg "Invalid base64url"
    }
  */
  fun fromBase64Url (base64url : String) : Result(Crypto.Error, Array(Number)) {
    `
    (() => {
      try {
        let base64 = #{base64url}
          .replace(/-/g, '+')
          .replace(/_/g, '/');
        // Add padding if needed
        while (base64.length % 4) {
          base64 += '=';
        }
        const binary = atob(base64);
        const bytes = new Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
          bytes[i] = binary.charCodeAt(i);
        }
        return #{Result.Ok(`bytes`)};
      } catch (e) {
        return #{Result.Err(Crypto.Error.EncodingError("Invalid base64url string"))};
      }
    })()
    `
  }

  /*
  Convert UTF-8 string to byte array.

    Crypto.Encoding.stringToBytes("hello")
    // Returns: [104, 101, 108, 108, 111]
  */
  fun stringToBytes (str : String) : Array(Number) {
    `
    (() => {
      const encoder = new TextEncoder();
      return Array.from(encoder.encode(#{str}));
    })()
    `
  }

  /*
  Convert byte array to UTF-8 string.

    case Crypto.Encoding.bytesToString([72, 101, 108, 108, 111]) {
      Ok(str) => dbg str  // "Hello"
      Err(error) => dbg "Invalid UTF-8"
    }
  */
  fun bytesToString (bytes : Array(Number)) : Result(Crypto.Error, String) {
    `
    (() => {
      try {
        const decoder = new TextDecoder('utf-8', { fatal: true });
        const uint8 = new Uint8Array(#{bytes});
        return #{Result.Ok(`decoder.decode(uint8)`)};
      } catch (e) {
        return #{Result.Err(Crypto.Error.EncodingError("Invalid UTF-8 byte sequence"))};
      }
    })()
    `
  }

  // Convert Uint8Array to Mint Array(Number)
  fun uint8ArrayToArray (uint8Array : Object) : Array(Number) {
    `Array.from(#{uint8Array})`
  }

  // Convert Mint Array(Number) to Uint8Array
  fun arrayToUint8Array (array : Array(Number)) : Object {
    `new Uint8Array(#{array})`
  }

  // Convert ArrayBuffer to Mint Array(Number)
  fun arrayBufferToArray (buffer : Object) : Array(Number) {
    `Array.from(new Uint8Array(#{buffer}))`
  }

  // Convert Mint Array(Number) to ArrayBuffer
  fun arrayToArrayBuffer (array : Array(Number)) : Object {
    `new Uint8Array(#{array}).buffer`
  }
}
