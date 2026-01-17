suite "Format Conversions - Hex" {
  test "hex encoding of all byte values" {
    let bytes =
      [0, 1, 127, 128, 254, 255]

    let hex =
      Crypto.Encoding.toHex(bytes)

    (String.size(hex) == 12 && Crypto.Encoding.fromHex(hex) == Result.Ok(bytes))
  }

  test "hex decode roundtrip with 256 bytes" {
    let bytes =
      Crypto.Random.bytes(256)

    let hex =
      Crypto.Encoding.toHex(bytes)

    Crypto.Encoding.fromHex(hex) == Result.Ok(bytes)
  }

  test "hex handles leading zeros" {
    let bytes =
      [0, 0, 1, 2]

    let hex =
      Crypto.Encoding.toHex(bytes)

    hex == "00000102"
  }
}

suite "Format Conversions - Base64" {
  test "base64 of ASCII text" {
    let bytes =
      Crypto.Encoding.stringToBytes("Hello")

    let base64 =
      Crypto.Encoding.toBase64(bytes)

    base64 == "SGVsbG8="
  }

  test "base64 of binary data" {
    let bytes =
      [0, 255, 128, 64]

    let base64 =
      Crypto.Encoding.toBase64(bytes)

    Crypto.Encoding.fromBase64(base64) == Result.Ok(bytes)
  }

  test "base64 padding variations" {
    let test1 =
      Crypto.Encoding.toBase64([1])

    let test2 =
      Crypto.Encoding.toBase64([1, 2])

    let test3 =
      Crypto.Encoding.toBase64([1, 2, 3])

    ((String.size(test1) > 0) && (String.size(test2) > 0) && (String.size(test3) > 0))
  }
}

suite "Format Conversions - Base64URL" {
  test "base64url of data with special chars" {
    let bytes =
      [255, 254, 253, 252]

    let base64url =
      Crypto.Encoding.toBase64Url(bytes)

    Crypto.Encoding.fromBase64Url(base64url) == Result.Ok(bytes)
  }

  test "base64url differs from base64 for special chars" {
    let bytes =
      [255, 255, 255]

    let base64 =
      Crypto.Encoding.toBase64(bytes)

    let base64url =
      Crypto.Encoding.toBase64Url(bytes)

    base64 != base64url
  }
}

suite "Format Conversions - String Encoding" {
  test "UTF-8 roundtrip with ASCII" {
    let str =
      "Hello, World!"

    let bytes =
      Crypto.Encoding.stringToBytes(str)

    Crypto.Encoding.bytesToString(bytes) == Result.Ok(str)
  }

  test "UTF-8 roundtrip with numbers" {
    let str =
      "12345"

    let bytes =
      Crypto.Encoding.stringToBytes(str)

    Crypto.Encoding.bytesToString(bytes) == Result.Ok(str)
  }

  test "UTF-8 roundtrip with special chars" {
    let str =
      "Hello! @#$%"

    let bytes =
      Crypto.Encoding.stringToBytes(str)

    Crypto.Encoding.bytesToString(bytes) == Result.Ok(str)
  }

  test "string to bytes produces bytes" {
    let str =
      "test"

    let bytes =
      Crypto.Encoding.stringToBytes(str)

    Array.size(bytes) > 0
  }
}

suite "Format Conversions - Cross-Format" {
  test "hex to base64 conversion" {
    let bytes =
      [1, 2, 3, 4, 5]

    let hex =
      Crypto.Encoding.toHex(bytes)

    let base64 =
      Crypto.Encoding.toBase64(bytes)

    ((String.size(hex) > 0) && (String.size(base64) > 0))
  }

  test "base64 to hex conversion" {
    let bytes =
      [72, 101, 108, 108, 111]

    let base64 =
      Crypto.Encoding.toBase64(bytes)

    case Crypto.Encoding.fromBase64(base64) {
      Ok(decoded) =>
        Crypto.Encoding.toHex(decoded) == Crypto.Encoding.toHex(bytes)

      Err => false
    }
  }

  test "string to hex to string" {
    let original =
      "test"

    let bytes =
      Crypto.Encoding.stringToBytes(original)

    let hex =
      Crypto.Encoding.toHex(bytes)

    case Crypto.Encoding.fromHex(hex) {
      Ok(decoded) =>
        Crypto.Encoding.bytesToString(decoded) == Result.Ok(original)

      Err => false
    }
  }
}

suite "Format Conversions - Error Handling" {
  test "invalid hex rejected" {
    let result =
      Crypto.Encoding.fromHex("ZZZZ")

    case result {
      Err => true
      Ok => false
    }
  }

  test "odd-length hex rejected" {
    let result =
      Crypto.Encoding.fromHex("ABC")

    case result {
      Err => true
      Ok => false
    }
  }

  test "invalid base64 rejected" {
    let result =
      Crypto.Encoding.fromBase64("!!!!")

    case result {
      Err => true
      Ok => false
    }
  }
}
