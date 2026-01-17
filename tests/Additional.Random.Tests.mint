suite "Additional Random Tests" {
  test "random bytes are different on successive calls" {
    let bytes1 =
      Crypto.Random.bytes(32)

    let bytes2 =
      Crypto.Random.bytes(32)

    bytes1 != bytes2
  }

  test "random hex values are different" {
    let hex1 =
      Crypto.Random.hex(16)

    let hex2 =
      Crypto.Random.hex(16)

    hex1 != hex2
  }

  test "random int respects upper bound" {
    let iterations = 10
    let max = 50
    let value1 = Crypto.Random.int(0, max)
    let value2 = Crypto.Random.int(0, max)
    let value3 = Crypto.Random.int(0, max)
    let value4 = Crypto.Random.int(0, max)
    let value5 = Crypto.Random.int(0, max)

    ((value1 < max) && (value2 < max) && (value3 < max) && (value4 < max) && (value5 < max))
  }

  test "random base64 generates valid output" {
    let base64 =
      Crypto.Random.base64(16)

    String.size(base64) > 0
  }

  test "random base64url generates valid output" {
    let base64url =
      Crypto.Random.base64Url(16)

    String.size(base64url) > 0
  }

  test "random base64 is different on successive calls" {
    let base64A =
      Crypto.Random.base64(16)

    let base64B =
      Crypto.Random.base64(16)

    base64A != base64B
  }

  test "random base64url is different on successive calls" {
    let base64urlA =
      Crypto.Random.base64Url(16)

    let base64urlB =
      Crypto.Random.base64Url(16)

    base64urlA != base64urlB
  }

  test "random bigInt generates valid number" {
    let bigInt =
      Crypto.Random.bigInt(256)

    String.size(bigInt) > 0
  }

  test "random bigInt with different bit lengths" {
    let bigIntSmall =
      Crypto.Random.bigInt(128)

    let bigIntLarge =
      Crypto.Random.bigInt(256)

    String.size(bigIntLarge) > String.size(bigIntSmall)
  }

  test "random bigInt generates different values" {
    let bigIntA =
      Crypto.Random.bigInt(256)

    let bigIntB =
      Crypto.Random.bigInt(256)

    bigIntA != bigIntB
  }
}
