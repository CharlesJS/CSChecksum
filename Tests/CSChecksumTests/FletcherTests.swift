//
//  FletcherTests.swift
//  CSChecksum
//

import Testing

@testable import CSChecksum

// Checks the SIMD Adler-32 and Fletcher-64 code against plain scalar versions, using sizes on either side of
// the internal chunk limits, byte patterns that push the accumulators toward overflow, and several alignments.

/// Fletcher-64 as used by APFS: little-endian 32-bit words, both sums reduced mod 2^32 - 1.
/// A trailing partial word is ignored.
private func referenceFletcher64(_ bytes: [UInt8]) -> (lowSum: UInt64, highSum: UInt64) {
    let modValue = UInt64(UInt32.max)
    var lo: UInt64 = 0
    var hi: UInt64 = 0

    for i in stride(from: 0, to: bytes.count - 3, by: 4) {
        let word = UInt64(bytes[i]) | UInt64(bytes[i + 1]) << 8 | UInt64(bytes[i + 2]) << 16 | UInt64(bytes[i + 3]) << 24
        lo = (lo + word) % modValue
        hi = (hi + lo) % modValue
    }

    return (lowSum: lo, highSum: hi)
}

/// Adler-32 as specified by RFC 1950.
private func referenceAdler32(_ bytes: [UInt8]) -> UInt32 {
    var a: UInt32 = 1
    var b: UInt32 = 0

    for byte in bytes {
        a = (a + UInt32(byte)) % 65521
        b = (b + a) % 65521
    }

    return b << 16 | a
}

/// Small deterministic generator, so every run sees the same "random" data.
struct SplitMix64 {
    var state: UInt64

    mutating func next() -> UInt64 {
        self.state &+= 0x9E37_79B9_7F4A_7C15
        var z = self.state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

enum BytePattern: String, CaseIterable, CustomTestStringConvertible, Sendable {
    case random
    /// All-ones words are 0 mod 2^32 - 1, so for Fletcher-64 only an overflow can make the result nonzero.
    case allFF
    /// Little-endian 0xFFFFFFFE words: the largest nonzero value mod 2^32 - 1.
    case maxResidueWords
    /// Random bytes in 0xF0...0xFF.
    case highBytes
    /// Random colours with alpha 0xFF in every 4th byte, like raw pixel data.
    case opaqueRGBA

    var testDescription: String { self.rawValue }

    func bytes(count: Int) -> [UInt8] {
        var rng = SplitMix64(state: UInt64(count))

        return (0..<count).map { i in
            switch self {
            case .random: UInt8(truncatingIfNeeded: rng.next())
            case .allFF: 0xFF
            case .maxResidueWords: i % 4 == 0 ? 0xFE : 0xFF
            case .highBytes: 0xF0 | UInt8(truncatingIfNeeded: rng.next() & 0x0F)
            case .opaqueRGBA: i % 4 == 3 ? 0xFF : UInt8(truncatingIfNeeded: rng.next())
            }
        }
    }
}

/// Copies `bytes` to `offset` bytes past a 16-byte-aligned address, to control how the input lines up with the
/// SIMD vectors.
private func withBytes<R>(_ bytes: [UInt8], atOffset offset: Int, _ body: (UnsafeRawBufferPointer) -> R) -> R {
    let storage = UnsafeMutableRawBufferPointer.allocate(byteCount: bytes.count + offset, alignment: 16)
    defer { storage.deallocate() }

    let placed = UnsafeMutableRawBufferPointer(rebasing: storage[offset...])
    placed.copyBytes(from: bytes)

    return body(UnsafeRawBufferPointer(placed))
}

private func nativeBytes(_ value: some FixedWidthInteger) -> [UInt8] {
    withUnsafeBytes(of: value) { Array($0) }
}

// Adler-32 chunks are 344 x 16 bytes (5504); Fletcher-64 chunks are 23170 x 16 bytes (370720).
// The sizes just past each limit catch a chunk constant that is too large.
let referenceTestSizes = [
    0, 1, 3, 4, 15, 16, 17, 4088, 4112, 4128, 5488, 5504, 5520, 5552, 5568, 10_240, 65_536, 370_720, 370_736, 1 << 20
]
let referenceTestOffsets = [0, 1, 4, 12]

@Test(arguments: BytePattern.allCases, referenceTestSizes)
func testFletcher64CoreMatchesReference(pattern: BytePattern, size: Int) {
    let bytes = pattern.bytes(count: size)
    let expected = referenceFletcher64(bytes)

    for offset in referenceTestOffsets {
        let result = withBytes(bytes, atOffset: offset) { Fletcher.fletcher64(bytes: $0) }

        #expect(result.lowSum == expected.lowSum, "offset \(offset)")
        #expect(result.highSum == expected.highSum, "offset \(offset)")
    }
}

@Test(arguments: BytePattern.allCases, referenceTestSizes)
func testAdler32CoreMatchesReference(pattern: BytePattern, size: Int) {
    let bytes = pattern.bytes(count: size)
    let expected = referenceAdler32(bytes)

    for offset in referenceTestOffsets {
        let result = withBytes(bytes, atOffset: offset) { Fletcher.adler32(bytes: $0) }

        #expect(result == expected, "offset \(offset)")
    }
}

// Whole words only, so these don't depend on how a trailing partial word is treated.
@Test(arguments: BytePattern.allCases, [4, 4088, 4128, 5568, 10_240, 65_536])
func testSingleUpdateMatchesReference(pattern: BytePattern, size: Int) {
    let bytes = pattern.bytes(count: size)
    let expectedAdler = referenceAdler32(bytes)
    let expectedFletcherSums = referenceFletcher64(bytes)
    let expectedFletcher = expectedFletcherSums.highSum << 32 | expectedFletcherSums.lowSum

    var adler32 = CSChecksum.adler32()
    adler32.update(withInputData: bytes)
    #expect(adler32.finalize() == expectedAdler)

    var fletcher = CSChecksum.fletcher64(withCheckBytes: false)
    fletcher.update(withInputData: bytes)
    #expect(fletcher.finalize() == expectedFletcher)

    #expect(Array(CSChecksum.checksum(for: bytes, algorithm: .adler32)) == nativeBytes(expectedAdler))
    #expect(
        Array(CSChecksum.checksum(for: bytes, algorithm: .fletcher64(withCheckBytes: false))) ==
            nativeBytes(expectedFletcher)
    )

    // Appending the check bytes should bring both sums to zero.
    var fletcherWithCheckBytes = CSChecksum.fletcher64(withCheckBytes: true)
    fletcherWithCheckBytes.update(withInputData: bytes)

    var verify = CSChecksum.fletcher64(withCheckBytes: false)
    verify.update(withInputData: bytes + nativeBytes(fletcherWithCheckBytes.finalize().littleEndian))
    #expect(verify.finalize() == 0)
}

@Test(arguments: BytePattern.allCases)
func testStreamingUpdatesMatchReference(pattern: BytePattern) {
    var rng = SplitMix64(state: 0xC0FFEE)

    for _ in 0..<10 {
        // Whole words in total, but split at arbitrary points, so Fletcher-64 has to carry partial words between
        // updates and each piece starts at a different alignment.
        let size = 4 * Int(rng.next() % 25_000)
        let bytes = pattern.bytes(count: size)

        var adler32 = CSChecksum.adler32()
        var fletcher = CSChecksum.fletcher64(withCheckBytes: false)

        var start = 0
        while start < size {
            let end = min(size, start + 1 + Int(rng.next() % 12_000))
            adler32.update(withInputData: bytes[start..<end])
            fletcher.update(withInputData: bytes[start..<end])
            start = end
        }

        let expectedFletcher = referenceFletcher64(bytes)

        #expect(adler32.finalize() == referenceAdler32(bytes), "size \(size)")
        #expect(fletcher.finalize() == expectedFletcher.highSum << 32 | expectedFletcher.lowSum, "size \(size)")
    }
}
