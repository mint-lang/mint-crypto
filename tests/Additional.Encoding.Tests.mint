suite "Additional Encoding Tests" {
  test "base64 with special characters roundtrip" {
    let bytes =
      [0, 255, 128, 64, 32, 16]

    let base64 =
      Crypto.Encoding.toBase64(bytes)

    Crypto.Encoding.fromBase64(base64) == Result.Ok(bytes)
  }

  test "hex encoding uppercase/lowercase consistency" {
    let bytes =
      [15, 16, 255]

    let hex =
      Crypto.Encoding.toHex(bytes)

    String.size(hex) == 6
  }

  test "stringToBytes handles unicode" {
    let str =
      "Hello 🌍"

    let bytes =
      Crypto.Encoding.stringToBytes(str)

    Array.size(bytes) > 0
  }
}
