//
//  CSChecksumAlgorithm.swift
//  CSChecksum
//
//  Created by Charles Srstka on 1/26/25.
//

public enum CSChecksumAlgorithm: Codable, CustomStringConvertible, Hashable, Sendable {
    case adler32
    case posix
    case crc32
    case crc32c
    case fletcher64(withCheckBytes: Bool)
#if Crypto
    case md5     /// WARNING: Not secure. Included for use in parsing legacy file types only.
    case sha1    /// WARNING: Not secure. Included for use in parsing legacy file types only.
    case sha256
    case sha384
    case sha512

    case sha3_256 /// Note: available on macOS / iOS 26.0 and higher only
    case sha3_384 /// Note: available on macOS / iOS 26.0 and higher only
    case sha3_512 /// Note: available on macOS / iOS 26.0 and higher only

    /// WARNING: on macOS, SHA512/256 currently uses a janky, slow, potentially insecure hand-written algorithm.
    /// It is here solely so that it is possible to verify file formats that use SHA-512/256 signatures.
    /// For serious cryptographic needs, please use another algorithm.
    case sha512_256


#if canImport(CommonCrypto)
    case md2     /// WARNING: Not secure. Included for use in parsing legacy file types only.
    case sha224
#endif
#endif

    public var description: String {
        switch self {
        case .adler32:
            return "Adler32"
        case .crc32:
            return "CRC32"
        case .crc32c:
            return "CRC32C"
        case .fletcher64(let withCheckBytes):
            return "Fletcher64 " + (withCheckBytes ? "with" : "without") + " check bytes"
        case .posix:
            return "POSIX"
#if Crypto
        case .md5:
            return "MD5"
        case .sha1:
            return "SHA-1"
        case .sha256:
            return "SHA-256"
        case .sha384:
            return "SHA-384"
        case .sha512:
            return "SHA-512"
        case .sha512_256:
            return "SHA-512/256"
        case .sha3_256:
            return "SHA3-256"
        case .sha3_384:
            return "SHA3-384"
        case .sha3_512:
            return "SHA3-512"
#if canImport(CommonCrypto)
        case .md2:
            return "MD2"
        case .sha224:
            return "SHA-224"
#endif
#endif
        }
    }
}
