import Foundation
import Testing

#if canImport(Darwin)
import System
#else
import SystemPackage
#endif

@testable import CSChecksum

struct Fixture: CustomTestStringConvertible, CustomTestArgumentEncodable, Sendable {
    enum DataChecksumAlgorithm {
        case md2
        case md5
        case sha1
        case sha224
        case sha256
        case sha384
        case sha512
        case sha512_256
        case sha3_256
        case sha3_384
        case sha3_512
    }

    let url: URL
    let intChecksums: [CSChecksumAlgorithm : (UInt, Int)]
    let dataChecksums: [CSChecksumAlgorithm : Data]

    var testDescription: String { url.lastPathComponent }
    func encodeTestArgument(to encoder: some Encoder) throws { try self.url.encode(to: encoder) }

    init(
        name: String,
        intChecksums: [CSChecksumAlgorithm: (UInt, Int)],
        dataChecksums: [DataChecksumAlgorithm: String]
    ) {
        self.url = Bundle.module.url(forResource: name, withExtension: "", subdirectory: "fixtures")!

        self.intChecksums = intChecksums
        var mergedDataChecksums = intChecksums.mapValues { Self.convertChecksumInt($0.0, $0.1) }

#if Crypto
        for (type, cksumString) in dataChecksums {
            let cksumData = Self.convertChecksumString(cksumString)
            switch type {
            case .md5: mergedDataChecksums[.md5] = cksumData
            case .sha1: mergedDataChecksums[.sha1] = cksumData
            case .sha256: mergedDataChecksums[.sha256] = cksumData
            case .sha512: mergedDataChecksums[.sha512] = cksumData
            case .sha512_256: mergedDataChecksums[.sha512_256] = cksumData
            case .sha3_256: mergedDataChecksums[.sha3_256] = cksumData
            case .sha3_384: mergedDataChecksums[.sha3_384] = cksumData
            case .sha3_512: mergedDataChecksums[.sha3_512] = cksumData
#if canImport(CommonCrypto)
            case .md2: mergedDataChecksums[.md2] = cksumData
            case .sha224: mergedDataChecksums[.sha224] = cksumData
            case .sha384: mergedDataChecksums[.sha384] = cksumData
#else
            case .md2: break
            case .sha224: break
            case .sha384: break
#endif
            }
        }
#endif

        self.dataChecksums = mergedDataChecksums
    }

    private static func convertChecksumString(_ cksumString: String) -> Data {
        var iterator = cksumString.makeIterator()
        var data = Data()

        while let hi = iterator.next(), let lo = iterator.next() {
            data.append(UInt8("\(hi)\(lo)", radix: 16)!)
        }

        return data
    }

    private static func convertChecksumInt<I: FixedWidthInteger>(_ cksum: I, _ length: Int) -> Data {
        var i = cksum

        return withUnsafeBytes(of: &i) { Data($0.prefix(length)) }
    }
}

let fixtures: [Fixture] = [
    Fixture(
        name: "empty",
        intChecksums: [
            .adler32: (1, 4),
            .crc32: (0, 4),
            .crc32c: (0, 4),
            .fletcher64(withCheckBytes: true): (0xffffffffffffffff, 8),
            .fletcher64(withCheckBytes: false): (0, 8),
            .posix: (0xffffffff, 4)
        ],
        dataChecksums: [
            .md2: "8350e5a3e24c153df2275c9f80692773",
            .md5: "d41d8cd98f00b204e9800998ecf8427e",
            .sha1: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            .sha224: "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
            .sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            .sha384: "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
            .sha512: "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f6" +
                "3b931bd47417a81a538327af927da3e",
            .sha512_256: "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
            .sha3_256: "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
            .sha3_384: "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
            .sha3_512: "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558" +
                "f500199d95b6d3e301758586281dcd26"
        ]
    ),
    Fixture(
        name: "gettysburg.txt",
        intChecksums: [
            .adler32: (0xa6f11300, 4),
            .crc32: (0x2eb43d19, 4),
            .crc32c: (0x11e42979, 4),
            .posix: (0x5ec96f92, 4)
        ],
        dataChecksums: [
            .md2: "a9095080724e5beffc35ed027f0d84a7",
            .md5: "f7cf20533efd90326ee656e72e22801d",
            .sha1: "1ad822f01126b638ba4c3ca56df32f2087d84b90",
            .sha224: "27240785a8f5911147d5b2e73c3760b828185a7f6b74c7a9c3b5b987",
            .sha256: "463d2aa337dd761d9d634e82b19df72084a162a65511a488d8bacf7cbeb455f9",
            .sha384: "1b98237747fce47f94d2a0c69f8090775d5475471e7ec2c9c024318fc7062361ace122fda22ca7da3e98a051ea7c9118",
            .sha512: "4728caf36f2776d8192123d4650a8af19c44430b317140d7224609c6c58f3ba2f7749f716c1c7b93fb67cc52264d55dd" +
                "854e34f47acf1d207966dd82965275f0",
            .sha512_256: "7d849c5b8d0b607e80c3d6149b7fd44c6d2f600eb3288d7ab65a502bf2f74d64",
            .sha3_256: "a644942016d07c0e743ec0c4c6fccbe162efbf201fd4a7aba78eeb9223ba4d51",
            .sha3_384: "6222d0982083382e03e9162cef416a02954972ed5821e678617f8502f850ae2ace706f5b067714e8a224b268a71fa653",
            .sha3_512: "154e177831e65b5759973ea809ff051f6f98c780a3b195a282f88d4c5d90977b0a38104720b7d762431c9f988a0b2e64" +
                "5829815b10687c9712b714655d3deb15"
        ]
    ),
    Fixture(
        name: "test.mp4",
        intChecksums: [
            .adler32: (0x15d66bec, 4),
            .crc32: (0xc3a867a9, 4),
            .crc32c: (0x31182ee1, 4),
            .posix: (0xf63439f7, 4)
        ],
        dataChecksums: [
            .md2: "6e67e0fdb7f7e66b8a7bff24978c2e2e",
            .md5: "ca971677116da0b83e22485bb5ae840f",
            .sha1: "1623262fb1f52c1b844cbe3b6e8f3caf830ff4f5",
            .sha224: "eefcc05380a3d28ef30e6ea1aacbadb78e93602837aef1b1b0a23c6f",
            .sha256: "9f08a180929681536a0d0ab59fba8454fed8c1d10f3cda17f4ad04793d7583a7",
            .sha384: "f078a1cad9a3be1d8da82bf12e7229611a26b13721c39a1df277d789288e037b01f07d8dde8b412ef9d816c8d81ecc9b",
            .sha512: "61e6863b59c3bce19d0187401ca0ec58a527bc5e147f0864cb8001b520b57e0e7ad57f5801c46d28b445cdb7d0768582" +
                "f7b921315997655125d8a65444d26add",
            .sha512_256: "e378b3197275e86ed624a998aac860011e758e45361234e86cb5db628317db72",
            .sha3_256: "f017316620892a21174bf0301100d702c9f16518ec62e53e26ecdb8cab072c5a",
            .sha3_384: "1b4555f8adacf4f558df216b68b6f6a4d59283f3902bc4f733e74e57bbdb22677342e812def97bbcdf71a806a0dd8fe3",
            .sha3_512: "172d6fe842043a6359e87aa93ccb7294b6c5ec0dd399084f0aaf0197c7c8cd644ccf50f66fab147d2765f5f4c8ce6ce2" +
                "d8ada42d68c850cd454b9164c0044e84"
        ]
    ),
    Fixture(
        name: "hello.png",
        intChecksums: [
            .adler32: (0xb719d50c, 4),
            .crc32: (0xcf8bf108, 4),
            .crc32c: (0x46b46c53, 4),
            .posix: (0xc3a0ef52, 4)
        ],
        dataChecksums: [
            .md2: "a9b1d6ecfc5b29fc70249b3c25138514",
            .md5: "fe08257dd19c051f6466fb5ecd8936be",
            .sha1: "d25f664243e3e78736ef94db9bd890e969aa42e5",
            .sha224: "0c1f63615fa1af4c79d8a33051f6bc81a84cbee6f09396d021327566",
            .sha256: "86d943916bd63acfa04390897d763b2390b2bfb9ba206036cb87cb275fd1153c",
            .sha384: "5576ca254a79a5655fb47196b159245d37af2fa807e4d1a676c4e577b0727ef33a80d4b89a1d328d7f7eed7008c17957",
            .sha512: "362fa03bdd36ca1890da39be8e71e4a07f97aa0105df91e241548d1dbd7b00ab63b5cede22d8c35ca821bacb85438a95" +
                "382cf98ababa137d49317c1edaf31f6b",
            .sha512_256: "3c13d78335334616fb2159ca56667f6d8f1c0d19b4bc2b825981632f98071f74",
            .sha3_256: "40b85032718961743615fb13abeb1e24275dc8015510db36e44b8bb0f02a6320",
            .sha3_384: "f7d6439d4b32a8731a6c30b792556a69594fcb0bcb6f6e0cf31060b3d5fbe7bad67408c7bae0f69e21763c4833142463",
            .sha3_512: "7f16dc11ac0b8c5f53d04d0a748b6f008c890c3d8f7e2ea25dec29c3cde928ef0ba7111e72beb5d682c001de7d288338" +
                "2408b109d49901f46476f3c37c442e32"
        ]
    ),
    Fixture(
        name: "block0",
        intChecksums: [
            .adler32: (0x613b0e39, 4),
            .crc32: (0x57e9754e, 4),
            .crc32c: (0x8fea43e4, 4),
            .fletcher64(withCheckBytes: true): (0x12a43341c1dba050, 8),
            .fletcher64(withCheckBytes: false): (0x12a433412b802c6e, 8),
            .posix: (0x4edc3f86, 4),
        ],
        dataChecksums: [:]
    ),
    Fixture(
        name: "opaque.rgba",
        intChecksums: [
            .adler32: (0x6423f41e, 4),
            .crc32: (0x88d3cb77, 4),
            .crc32c: (0x5fe49f05, 4),
            .fletcher64(withCheckBytes: true): (0x2e91dca2bce1d45f, 8),
            .fletcher64(withCheckBytes: false): (0x2e91dca2148c4efe, 8),
            .posix: (0x684c98ad, 4)
        ],
        dataChecksums: [:]
    )
]

@Test(arguments: fixtures)
func testIntChecksums(fixture: Fixture) throws {
    let url = fixture.url

    var adler32 = CSChecksum.adler32()
    var crc32 = CSChecksum.crc32()
    var crc32c = CSChecksum.crc32c()
    var fletch64Check = CSChecksum.fletcher64(withCheckBytes: true)
    var posix = CSChecksum.posix()

    let handle = try FileHandle(forReadingFrom: url)
    defer { _ = try? handle.close() }

    while let chunk = try handle.read(upToCount: 1024), !chunk.isEmpty {
        adler32.update(withInputData: chunk)
        crc32.update(withInputData: chunk)
        crc32c.update(withInputData: chunk)
        fletch64Check.update(withInputData: chunk)
        posix.update(withInputData: chunk)
    }

    // updating with an empty data should have no effect on the result
    adler32.update(withInputData: Data())
    crc32.update(withInputData: Data())
    crc32c.update(withInputData: Data())
    fletch64Check.update(withInputData: Data())
    posix.update(withInputData: Data())

    let checksums: [CSChecksumAlgorithm: (UInt, Int)] = [
        .adler32: (UInt(adler32.finalize()), 4),
        .crc32: (UInt(crc32.finalize()), 4),
        .crc32c: (UInt(crc32c.finalize()), 4),
        .fletcher64(withCheckBytes: true): (UInt(fletch64Check.finalize()), 8),
        .posix: (UInt(posix.finalize()), 4),
    ]

    for (algorithm, checksum) in checksums {
        if let expected = fixture.intChecksums[algorithm] {
            if checksum != expected {
                print("failure for \(algorithm)")
            }

            #expect(
                checksum == expected,
                "\(algorithm.description): expected \(String(expected.0, radix: 16)), got \(String(checksum.0, radix: 16))"
            )
        }
    }
}

@Test(arguments: fixtures)
func testDataChecksums(fixture: Fixture) throws {
    let url = fixture.url
    let data = try Data(contentsOf: url)

    var adler32 = CSChecksum(algorithm: .adler32)
    var crc32 = CSChecksum(algorithm: .crc32)
    var crc32c = CSChecksum(algorithm: .crc32c)
    var fletcherWithCheckBytes = CSChecksum(algorithm: .fletcher64(withCheckBytes: true))
    var fletcherWithoutCheckBytes = CSChecksum(algorithm: .fletcher64(withCheckBytes: false))
    var posix = CSChecksum(algorithm: .posix)
#if Crypto
    var md5 = CSChecksum(algorithm: .md5)
    var sha1 = CSChecksum(algorithm: .sha1)
    var sha256 = CSChecksum.sha256()
    var sha384 = CSChecksum.sha384()
    var sha512 = CSChecksum.sha512()
    var sha512_256 = CSChecksum.sha512_256()

    var sha3_256: CSChecksum? = if #available(macOS 26.0, *) { CSChecksum.sha3_256() } else { nil }
    var sha3_384: CSChecksum? = if #available(macOS 26.0, *) { CSChecksum.sha3_384() } else { nil }
    var sha3_512: CSChecksum? = if #available(macOS 26.0, *) { CSChecksum.sha3_512() } else { nil }
#if canImport(CommonCrypto)
    var md2 = CSChecksum(algorithm: .md2)
    var sha224 = CSChecksum.sha224()
#endif
#endif

    let handle = try FileHandle(forReadingFrom: url)
    defer { _ = try? handle.close() }

    while let chunk = try handle.read(upToCount: 1024), !chunk.isEmpty {
        adler32.update(withInputData: chunk)
        crc32.update(withInputData: chunk)
        crc32c.update(withInputData: chunk)
        fletcherWithCheckBytes.update(withInputData: chunk)
        fletcherWithoutCheckBytes.update(withInputData: chunk)
        posix.update(withInputData: chunk)
#if Crypto
        md5.update(withInputData: chunk)
        sha1.update(withInputData: chunk)
        sha256.update(withInputData: chunk)
        sha384.update(withInputData: chunk)
        sha512.update(withInputData: chunk)
        sha512_256.update(withInputData: chunk)
        sha3_256?.update(withInputData: chunk)
        sha3_384?.update(withInputData: chunk)
        sha3_512?.update(withInputData: chunk)
#if canImport(CommonCrypto)
        md2.update(withInputData: chunk)
        sha224.update(withInputData: chunk)
#endif
#endif
    }

    // updating with an empty data should have no effect on the result
    adler32.update(withInputData: Data())
    crc32.update(withInputData: Data())
    crc32c.update(withInputData: Data())
    fletcherWithCheckBytes.update(withInputData: Data())
    fletcherWithoutCheckBytes.update(withInputData: Data())
    posix.update(withInputData: Data())
#if Crypto
    md5.update(withInputData: Data())
    sha1.update(withInputData: Data())
    sha256.update(withInputData: Data())
    sha384.update(withInputData: Data())
    sha512.update(withInputData: Data())
    sha512_256.update(withInputData: Data())
    sha3_256?.update(withInputData: Data())
    sha3_384?.update(withInputData: Data())
    sha3_512?.update(withInputData: Data())
#if canImport(CommonCrypto)
    md2.update(withInputData: Data())
    sha224.update(withInputData: Data())
#endif
#endif

#if Crypto
#if canImport(CommonCrypto)
    let ccChecksums: [CSChecksumAlgorithm: Data] = [
        .md2: Data(md2.finalize()),
        .sha224: Data(sha224.finalize()),
    ]
#else
    let ccChecksums: [CSChecksumAlgorithm: Data] = [:]
#endif

    let cryptoChecksums: [CSChecksumAlgorithm: Data] = [
        .md5: Data(md5.finalize()),
        .sha1: Data(sha1.finalize()),
        .sha256: Data(sha256.finalize()),
        .sha384: Data(sha384.finalize()),
        .sha512: Data(sha512.finalize()),
        .sha512_256: Data(sha512_256.finalize()),
        .sha3_256: Data(sha3_256?.finalize() ??  []),
        .sha3_384: Data(sha3_384?.finalize() ??  []),
        .sha3_512: Data(sha3_512?.finalize() ?? [])
    ].merging(ccChecksums) { $1 }
#else
    let cryptoChecksums: [CSChecksumAlgorithm: Data] = [:]
#endif

    let checksums: [CSChecksumAlgorithm: Data] = [
        .adler32: Data(adler32.finalize()),
        .crc32: Data(crc32.finalize()),
        .crc32c: Data(crc32c.finalize()),
        .fletcher64(withCheckBytes: true): Data(fletcherWithCheckBytes.finalize()),
        .fletcher64(withCheckBytes: false): Data(fletcherWithoutCheckBytes.finalize()),
        .posix: Data(posix.finalize()),
    ].merging(cryptoChecksums) { $1 }

    for (algorithm, checksumData) in checksums {
#if Crypto && canImport(Darwin)
        if #unavailable(macOS 26.0), [.sha3_256, .sha3_384, .sha3_512].contains(algorithm) {
            continue
        }
#endif

        if let expected = fixture.dataChecksums[algorithm] {
            if checksumData != expected {
                print("failure for \(algorithm)")
            }

            #expect(checksumData == expected)
            #expect(Data(CSChecksum.checksum(for: data, algorithm: algorithm)) == expected)
            #expect(Data(try CSChecksum.checksum(at: FilePath(url.path), algorithm: algorithm)) == expected)
#if Foundation
            #expect(Data(try CSChecksum.checksum(at: url, algorithm: algorithm)) == expected)
#endif
        }
    }
}

@Test(arguments: fixtures)
func testCCharInputData(fixture: Fixture) throws {
    let url = fixture.url

    var adler32 = CSChecksum.adler32()
    var crc32 = CSChecksum.crc32()
    var crc32c = CSChecksum.crc32c()
    var fletch64Check = CSChecksum.fletcher64(withCheckBytes: true)
    var posix = CSChecksum.posix()

    let handle = try FileHandle(forReadingFrom: url)
    defer { _ = try? handle.close() }

    while let chunk = try handle.read(upToCount: 1024)?.map({ CChar(bitPattern: $0) }), !chunk.isEmpty {
        adler32.update(withInputData: chunk)
        crc32.update(withInputData: chunk)
        crc32c.update(withInputData: chunk)
        fletch64Check.update(withInputData: chunk)
        posix.update(withInputData: chunk)
    }

    // updating with an empty data should have no effect on the result
    adler32.update(withInputData: [] as [CChar])
    crc32.update(withInputData: [] as [CChar])
    crc32c.update(withInputData: [] as [CChar])
    fletch64Check.update(withInputData: [] as [CChar])
    posix.update(withInputData: [] as [CChar])

    let checksums: [CSChecksumAlgorithm: (UInt, Int)] = [
        .adler32: (UInt(adler32.finalize()), 4),
        .crc32: (UInt(crc32.finalize()), 4),
        .crc32c: (UInt(crc32c.finalize()), 4),
        .fletcher64(withCheckBytes: true): (UInt(fletch64Check.finalize()), 8),
        .posix: (UInt(posix.finalize()), 4),
    ]

    for (algorithm, checksum) in checksums {
        if let expected = fixture.intChecksums[algorithm] {
            if checksum != expected {
                print("failure for \(algorithm)")
            }

            #expect(
                checksum == expected,
                "\(algorithm.description): expected \(String(expected.0, radix: 16)), got \(String(checksum.0, radix: 16))"
            )
        }
    }
}

#if canImport(Darwin)
@available(macOS 12.0, *)
@Test(arguments: fixtures)
func testAsyncDataChecksums(fixture: Fixture) async throws {
    let url = fixture.url

    let handle = try FileHandle(forReadingFrom: url)
    defer { _ = try? handle.close() }

    for (algorithm, expected) in fixture.dataChecksums {
        let bufSizes = [1024, 10, 1023, 10240]

        for eachBufSize in bufSizes {
#if Crypto && canImport(Darwin)
            if #unavailable(macOS 26.0), [.sha3_256, .sha3_384, .sha3_512].contains(algorithm) { continue }
#endif

            try handle.seek(toOffset: 0)
            let checksum = try await CSChecksum.checksum(
                for: handle.bytes,
                algorithm: algorithm,
                bufferSize: eachBufSize
            )

            func checksumString(_ data: some Collection<UInt8>) -> String {
                data.map { String(format: "%02x", $0) }.joined()
            }

            #expect(
                Data(checksum) == expected,
                "\(algorithm.description): expected \(checksumString(expected)), got \(checksumString(checksum))"
            )
        }
    }
}
#endif

@Test(arguments: fixtures)
func testNonContiguous(fixture: Fixture) throws {
    struct NonContiguousData: Collection {
        let data: AnyCollection<UInt8>

        var startIndex: AnyIndex { self.data.startIndex }
        var endIndex: AnyIndex { self.data.endIndex }

        func index(after i: AnyIndex) -> AnyIndex { self.data.index(after: i) }
        subscript(position: AnyIndex) -> UInt8 { self.data[position] }

        func withContiguousStorageIfAvailable<R>(_ body: (UnsafeBufferPointer<UInt8>) throws -> R) rethrows -> R? { nil }
    }

    let url = fixture.url
    let data = try Data(contentsOf: url)

    var adler32 = CSChecksum(algorithm: .adler32)
    var crc32 = CSChecksum(algorithm: .crc32)
    var crc32c = CSChecksum(algorithm: .crc32c)
    var fletcherWithCheckBytes = CSChecksum(algorithm: .fletcher64(withCheckBytes: true))
    var fletcherWithoutCheckBytes = CSChecksum(algorithm: .fletcher64(withCheckBytes: false))
    var posix = CSChecksum(algorithm: .posix)

    let handle = try FileHandle(forReadingFrom: url)
    defer { _ = try? handle.close() }

    while let chunk = try handle.read(upToCount: 1024), !chunk.isEmpty {
        let nonContiguousChunk = NonContiguousData(data: AnyCollection(chunk))

        adler32.update(withInputData: nonContiguousChunk)
        crc32.update(withInputData: nonContiguousChunk)
        crc32c.update(withInputData: nonContiguousChunk)
        fletcherWithCheckBytes.update(withInputData: nonContiguousChunk)
        fletcherWithoutCheckBytes.update(withInputData: nonContiguousChunk)
        posix.update(withInputData: nonContiguousChunk)
    }

    let checksums: [CSChecksumAlgorithm: Data] = [
        .adler32: Data(adler32.finalize()),
        .crc32: Data(crc32.finalize()),
        .crc32c: Data(crc32c.finalize()),
        .fletcher64(withCheckBytes: true): Data(fletcherWithCheckBytes.finalize()),
        .fletcher64(withCheckBytes: false): Data(fletcherWithoutCheckBytes.finalize()),
        .posix: Data(posix.finalize()),
    ]

    for (algorithm, checksumData) in checksums {
        if let expected = fixture.dataChecksums[algorithm] {
            if checksumData != expected {
                print("failure for \(algorithm)")
            }

            #expect(checksumData == expected)
            #expect(Data(CSChecksum.checksum(for: data, algorithm: algorithm)) == expected)
        }
    }
}

@Test(arguments: fixtures)
func testUnaligned(fixture: Fixture) throws {
    let url = fixture.url

    var adler32 = CSChecksum(algorithm: .adler32)
    var crc32 = CSChecksum(algorithm: .crc32)
    var crc32c = CSChecksum(algorithm: .crc32c)
    var fletcherWithCheckBytes = CSChecksum(algorithm: .fletcher64(withCheckBytes: true))
    var fletcherWithoutCheckBytes = CSChecksum(algorithm: .fletcher64(withCheckBytes: false))
    var posix = CSChecksum(algorithm: .posix)

#if Crypto
    var md5 = CSChecksum(algorithm: .md5)
    var sha1 = CSChecksum(algorithm: .sha1)
    var sha256 = CSChecksum.sha256()
    var sha512 = CSChecksum.sha512()
#if canImport(CommonCrypto)
    var md2 = CSChecksum(algorithm: .md2)
    var sha224 = CSChecksum.sha224()
    var sha384 = CSChecksum.sha384()
#endif
#endif

    let handle = try FileHandle(forReadingFrom: url)
    defer { _ = try? handle.close() }

    let largerBuffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 1025, alignment: 1)
    defer { largerBuffer.deallocate() }

    let buffer = UnsafeMutableRawBufferPointer(rebasing: largerBuffer.dropFirst())

    while let chunk = try handle.read(upToCount: 1024), !chunk.isEmpty {
        buffer.copyBytes(from: chunk)

        let chunkBuffer = UnsafeRawBufferPointer(rebasing: buffer.prefix(chunk.count))

        adler32.update(withInputData: chunkBuffer)
        crc32.update(withInputData: chunkBuffer)
        crc32c.update(withInputData: chunkBuffer)
        fletcherWithCheckBytes.update(withInputData: chunkBuffer)
        fletcherWithoutCheckBytes.update(withInputData: chunkBuffer)
        posix.update(withInputData: chunkBuffer)
#if Crypto
        md5.update(withInputData: chunkBuffer)
        sha1.update(withInputData: chunkBuffer)
        sha256.update(withInputData: chunkBuffer)
        sha512.update(withInputData: chunkBuffer)
#if canImport(CommonCrypto)
        md2.update(withInputData: chunkBuffer)
        sha224.update(withInputData: chunkBuffer)
        sha384.update(withInputData: chunkBuffer)
#endif
#endif
    }

    // updating with an empty data should have no effect on the result
    adler32.update(withInputData: Data())
    crc32.update(withInputData: Data())
    crc32c.update(withInputData: Data())
    fletcherWithCheckBytes.update(withInputData: Data())
    fletcherWithoutCheckBytes.update(withInputData: Data())
    posix.update(withInputData: Data())
#if Crypto
    md5.update(withInputData: Data())
    sha1.update(withInputData: Data())
    sha256.update(withInputData: Data())
    sha512.update(withInputData: Data())
#if canImport(CommonCrypto)
    md2.update(withInputData: Data())
    sha224.update(withInputData: Data())
    sha384.update(withInputData: Data())
#endif
#endif

#if Crypto
#if canImport(CommonCrypto)
    let ccChecksums: [CSChecksumAlgorithm: Data] = [
        .md2: Data(md2.finalize()),
        .sha224: Data(sha224.finalize()),
        .sha384: Data(sha384.finalize()),
    ]
#else
    let ccChecksums: [CSChecksumAlgorithm: Data] = [:]
#endif

    let cryptoChecksums: [CSChecksumAlgorithm: Data] = [
        .md5: Data(md5.finalize()),
        .sha1: Data(sha1.finalize()),
        .sha256: Data(sha256.finalize()),
        .sha512: Data(sha512.finalize())
    ].merging(ccChecksums) { $1 }
#else
    let cryptoChecksums: [CSChecksumAlgorithm: Data] = [:]
#endif

    let checksums: [CSChecksumAlgorithm: Data] = [
        .adler32: Data(adler32.finalize()),
        .crc32: Data(crc32.finalize()),
        .crc32c: Data(crc32c.finalize()),
        .fletcher64(withCheckBytes: true): Data(fletcherWithCheckBytes.finalize()),
        .fletcher64(withCheckBytes: false): Data(fletcherWithoutCheckBytes.finalize()),
        .posix: Data(posix.finalize()),
    ].merging(cryptoChecksums) { $1 }

    for (algorithm, checksumData) in checksums {
        if let expected = fixture.dataChecksums[algorithm] {
            if checksumData != expected {
                print("failure for \(algorithm)")
            }

            #expect(checksumData == expected)
        }
    }
}

@Suite
struct ExcessivelyLongInputData {
    static let excessivelyLongData: Data = {
        let repeated = "yes it goes on and on my friends".data(using: .ascii)!

        return (0..<134217728).reduce(into: Data()) { data, _ in
            data += repeated
        }
    }()

    init() {
        _ = Self.excessivelyLongData
    }

    @Test
    func testCRC32OnVeryLongData() throws {
        let expected = Data([0x56, 0x28, 0xe3, 0xe5])
        #expect(Data(CSChecksum.checksum(for: Self.excessivelyLongData, algorithm: .crc32)) == expected)
    }

    @Test
    func testCRC32COnVeryLongData() throws {
        let expected = Data([0x3a, 0x4a, 0x25, 0x33])
        #expect(Data(CSChecksum.checksum(for: Self.excessivelyLongData, algorithm: .crc32c)) == expected)
    }

#if Crypto
#if canImport(CommonCrypto)
    @Test
    func testSHA224OnVeryLongData() {
        let expected = Data([
            0xef, 0x7c, 0xa8, 0x6d, 0x5e, 0x86, 0x6c, 0xbc, 0xf7, 0xfe, 0x1e, 0x0d, 0xa1, 0xf4, 0x0c, 0x89,
            0x0d, 0xaf, 0x72, 0x59, 0x0c, 0x8f, 0x17, 0x0c, 0x7c, 0xec, 0x6b, 0x76
        ])

        #expect(Data(CSChecksum.checksum(for: Self.excessivelyLongData, algorithm: .sha224)) == expected)
    }
#endif

    @Test
    func testSHA512OnVeryLongData() {
        let expected = Data([
            0x2f, 0x76, 0xf7, 0xd0, 0x56, 0x1d, 0xe2, 0x48, 0x58, 0xfe, 0x5b, 0xa6, 0xc4, 0xda, 0x72, 0xfa,
            0x4c, 0xac, 0xc1, 0x8e, 0x35, 0xa7, 0x81, 0xf4, 0xeb, 0xe2, 0xfa, 0xe6, 0x48, 0xef, 0xfe, 0x01,
            0x72, 0x17, 0x74, 0x1d, 0xa3, 0x33, 0xb5, 0x5b, 0x31, 0x83, 0xf0, 0xfe, 0x74, 0xda, 0xe5, 0xb9,
            0xa8, 0xe8, 0x88, 0xaa, 0x84, 0x43, 0xa5, 0x7e, 0xb6, 0x2e, 0x3a, 0x94, 0x97, 0xa7, 0xf4, 0xcd
        ])

        #expect(Data(CSChecksum.checksum(for: Self.excessivelyLongData, algorithm: .sha512)) == expected)
    }
#endif
}

@Test
func testAlgorithmNames() {
    #expect(CSChecksumAlgorithm.adler32.description == "Adler32")
    #expect(CSChecksumAlgorithm.crc32.description == "CRC32")
    #expect(CSChecksumAlgorithm.crc32c.description == "CRC32C")
    #expect(CSChecksumAlgorithm.fletcher64(withCheckBytes: false).description == "Fletcher64 without check bytes")
    #expect(CSChecksumAlgorithm.fletcher64(withCheckBytes: true).description == "Fletcher64 with check bytes")
    #expect(CSChecksumAlgorithm.posix.description == "POSIX")
#if Crypto
    #expect(CSChecksumAlgorithm.md5.description == "MD5")
    #expect(CSChecksumAlgorithm.sha1.description == "SHA-1")
    #expect(CSChecksumAlgorithm.sha256.description == "SHA-256")
    #expect(CSChecksumAlgorithm.sha384.description == "SHA-384")
    #expect(CSChecksumAlgorithm.sha512.description == "SHA-512")
    #expect(CSChecksumAlgorithm.sha512_256.description == "SHA-512/256")
    #expect(CSChecksumAlgorithm.sha3_256.description == "SHA3-256")
    #expect(CSChecksumAlgorithm.sha3_384.description == "SHA3-384")
    #expect(CSChecksumAlgorithm.sha3_512.description == "SHA3-512")
#if canImport(CommonCrypto)
    #expect(CSChecksumAlgorithm.md2.description == "MD2")
    #expect(CSChecksumAlgorithm.sha224.description == "SHA-224")
#endif
#endif
}
