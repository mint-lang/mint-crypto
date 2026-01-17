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
}
