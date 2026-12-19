//
//  Fletcher.swift
//  CSChecksum
//
//  Created by Charles Srstka on 1/27/25.
//

// Based on implementations from:
// https://www.intel.com/content/www/us/en/developer/articles/technical/fast-computation-of-fletcher-checksums.html
// https://github.com/google/wuffs/blob/main/std/adler32/common_up_arm_neon.wuffs

struct Fletcher {
    private static let fletcher64VectorsPerChunk = 23170
    private static let adler32VectorsPerChunk = 344

    static func fletcher64(
        bytes: UnsafeRawBufferPointer,
        lowSum: UInt64 = 0,
        highSum: UInt64 = 0
    ) -> (lowSum: UInt64, highSum: UInt64) {
        if bytes.baseAddress?.alignedUp(for: UInt32.self) == bytes.baseAddress {
            let new = self.fletcher64(
                buffer: bytes.bindMemory(to: UInt32.self),
                lowSum: lowSum,
                highSum: highSum
            )

            return new
        } else {
            return withUnsafeTemporaryAllocation(of: UInt32.self, capacity: bytes.count / MemoryLayout<UInt32>.stride) { buf in
                _ = buf.withMemoryRebound(to: UInt8.self) {
                    $0.initialize(from: bytes)
                }

                return fletcher64(
                    buffer: UnsafeBufferPointer(buf),
                    lowSum: lowSum,
                    highSum: highSum
                )
            }
        }
    }

    static func fletcher64(
        buffer: UnsafeBufferPointer<UInt32>,
        lowSum: UInt64 = 0,
        highSum: UInt64 = 0
    ) -> (lowSum: UInt64, highSum: UInt64) {
        let modValue = UInt64(UInt32.max)

        let (prefix, vectors, suffix) = self.realignBuffer(buffer, to: SIMD4<UInt32>.self, groupSize: 1)

        var lo = lowSum
        var hi = highSum
        for word in prefix {
            lo &+= UInt64(word)
            hi &+= lo
        }

        lo %= modValue
        hi %= modValue

        for i in stride(from: vectors.startIndex, to: vectors.endIndex, by: self.fletcher64VectorsPerChunk) {
            let chunk = vectors[i...].prefix(self.fletcher64VectorsPerChunk)

            hi &+= lo &* UInt64(truncatingIfNeeded: chunk.count &<< 2)

            var vLo = SIMD2<UInt64>.zero
            var vHi = SIMD2<UInt64>.zero

            var col0 = SIMD2<UInt64>.zero
            var col1 = SIMD2<UInt64>.zero

            for vec in chunk {
                vHi &+= vLo

                vLo &+= SIMD2<UInt64>(truncatingIfNeeded: vec.lowHalf) &+ SIMD2<UInt64>(truncatingIfNeeded: vec.highHalf)

                col0 &+= SIMD2<UInt64>(truncatingIfNeeded: vec.lowHalf)
                col1 &+= SIMD2<UInt64>(truncatingIfNeeded: vec.highHalf)
            }

            vHi &<<= 2
            vHi &+= col0 &* SIMD2<UInt64>(4, 3)
            vHi &+= col1 &* SIMD2<UInt64>(2, 1)

            lo = (lo &+ UInt64(truncatingIfNeeded: vLo.wrappedSum())) % modValue
            hi = (hi &+ UInt64(truncatingIfNeeded: vHi.wrappedSum())) % modValue
        }

        for byte in suffix {
            lo &+= UInt64(byte)
            hi &+= lo
        }

        return (lowSum: lo % modValue, highSum: hi % modValue)
    }

    static func fletcher64Finalize(lowSum lo: UInt64, highSum hi: UInt64, includeCheckBytes: Bool) -> UInt64 {
        if includeCheckBytes {
            let modValue = UInt64(UInt32.max)

            let check1 = modValue &- ((lo &+ hi) % modValue)
            let check2 = modValue &- ((lo &+ check1) % modValue)

            return (check2 &<< 32) | check1
        }

        return (hi &<< 32) | lo
    }

    static func adler32(bytes: UnsafeRawBufferPointer, initialValue: UInt32 = 1) -> UInt32 {
        let modValue: UInt64 = 65521

        let (prefix, vectors, suffix) = self.realignBuffer(bytes, to: SIMD16<UInt8>.self, groupSize: 4)

        var lo = UInt64(truncatingIfNeeded: initialValue & 0xffff)
        var hi = UInt64(truncatingIfNeeded: initialValue &>> 16)
        for byte in prefix {
            lo &+= UInt64(byte)
            hi &+= lo
        }

        lo %= modValue
        hi %= modValue

        for i in stride(from: vectors.startIndex, to: vectors.endIndex, by: self.adler32VectorsPerChunk) {
            let chunk = vectors[i...].prefix(self.adler32VectorsPerChunk)

            hi &+= lo &* UInt64(truncatingIfNeeded: chunk.count &<< 4)

            var vLo = SIMD4<UInt32>.zero
            var vHi = SIMD4<UInt32>.zero

            var col0 = SIMD8<UInt16>.zero
            var col1 = SIMD8<UInt16>.zero
            var col2 = SIMD8<UInt16>.zero
            var col3 = SIMD8<UInt16>.zero
            var col4 = SIMD8<UInt16>.zero
            var col5 = SIMD8<UInt16>.zero
            var col6 = SIMD8<UInt16>.zero
            var col7 = SIMD8<UInt16>.zero

            for i in stride(from: chunk.startIndex, to: chunk.endIndex, by: 4) where chunk.endIndex - i >= 4 {
                vHi &+= vLo

                let v1 = chunk[i]
                let v2 = chunk[i + 1]
                let v3 = chunk[i + 2]
                let v4 = chunk[i + 3]

                let v1_lo = SIMD8<UInt16>(truncatingIfNeeded: v1.lowHalf)
                let v1_hi = SIMD8<UInt16>(truncatingIfNeeded: v1.highHalf)
                let v2_lo = SIMD8<UInt16>(truncatingIfNeeded: v2.lowHalf)
                let v2_hi = SIMD8<UInt16>(truncatingIfNeeded: v2.highHalf)
                let v3_lo = SIMD8<UInt16>(truncatingIfNeeded: v3.lowHalf)
                let v3_hi = SIMD8<UInt16>(truncatingIfNeeded: v3.highHalf)
                let v4_lo = SIMD8<UInt16>(truncatingIfNeeded: v4.lowHalf)
                let v4_hi = SIMD8<UInt16>(truncatingIfNeeded: v4.highHalf)

                let sum = ((v1_lo &+ v1_hi) &+ (v2_lo &+ v2_hi)) &+ ((v3_lo &+ v3_hi) &+ (v4_lo &+ v4_hi))

                vLo &+= SIMD4<UInt32>(truncatingIfNeeded: sum.lowHalf) &+ SIMD4<UInt32>(truncatingIfNeeded: sum.highHalf)

                col0 &+= v1_lo
                col1 &+= v1_hi
                col2 &+= v2_lo
                col3 &+= v2_hi
                col4 &+= v3_lo
                col5 &+= v3_hi
                col6 &+= v4_lo
                col7 &+= v4_hi
            }

            vHi &<<= 6
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col0.lowHalf) &* SIMD4<UInt32>(64, 63, 62, 61)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col0.highHalf) &* SIMD4<UInt32>(60, 59, 58, 57)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col1.lowHalf) &* SIMD4<UInt32>(56, 55, 54, 53)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col1.highHalf) &* SIMD4<UInt32>(52, 51, 50, 49)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col2.lowHalf) &* SIMD4<UInt32>(48, 47, 46, 45)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col2.highHalf) &* SIMD4<UInt32>(44, 43, 42, 41)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col3.lowHalf) &* SIMD4<UInt32>(40, 39, 38, 37)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col3.highHalf) &* SIMD4<UInt32>(36, 35, 34, 33)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col4.lowHalf) &* SIMD4<UInt32>(32, 31, 30, 29)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col4.highHalf) &* SIMD4<UInt32>(28, 27, 26, 25)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col5.lowHalf) &* SIMD4<UInt32>(24, 23, 22, 21)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col5.highHalf) &* SIMD4<UInt32>(20, 19, 18, 17)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col6.lowHalf) &* SIMD4<UInt32>(16, 15, 14, 13)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col6.highHalf) &* SIMD4<UInt32>(12, 11, 10, 9)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col7.lowHalf) &* SIMD4<UInt32>(8, 7, 6, 5)
            vHi &+= SIMD4<UInt32>(truncatingIfNeeded: col7.highHalf) &* SIMD4<UInt32>(4, 3, 2, 1)

            lo = (lo &+ UInt64(truncatingIfNeeded: vLo.wrappedSum())) % modValue
            hi = (hi &+ UInt64(truncatingIfNeeded: vHi.wrappedSum())) % modValue
        }

        for byte in suffix {
            lo &+= UInt64(byte)
            hi &+= lo
        }

        lo %= modValue
        hi %= modValue

        return UInt32(truncatingIfNeeded: (hi &<< 16) | lo)
    }

    @inline(__always)
    private static func adler32Combine(
        lo1: UInt64,
        hi1: UInt64,
        lo2: UInt64,
        hi2: UInt64,
        len2: UInt64,
        modValue: UInt64
    ) -> (lo: UInt64, hi: UInt64) {
        let rem = len2 % modValue
        let sum1 = lo1 &+ lo2 &+ modValue &- 1
        let sum2 = rem &* lo1 &+ hi1 &+ hi2 &+ modValue &- rem

        return (lo: sum1 % modValue, hi: sum2 % modValue)
    }

    @inline(__always)
    private static func realignBuffer<Source, Dest>(
        _ buffer: UnsafeBufferPointer<Source>,
        to dest: Dest.Type,
        groupSize: Int
    ) -> (
        prefix: UnsafeBufferPointer<Source>,
        aligned: UnsafeBufferPointer<Dest>,
        suffix: UnsafeBufferPointer<Source>
    ) {
        let (prefix, aligned, suffix) = self.realignBuffer(UnsafeRawBufferPointer(buffer), to: dest, groupSize: groupSize)

        return (prefix.assumingMemoryBound(to: Source.self), aligned, suffix.assumingMemoryBound(to: Source.self))
    }

    @inline(__always)
    private static func realignBuffer<Dest>(_ buffer: UnsafeRawBufferPointer, to dest: Dest.Type, groupSize: Int) -> (
        prefix: UnsafeRawBufferPointer,
        aligned: UnsafeBufferPointer<Dest>,
        suffix: UnsafeRawBufferPointer
    ) {
        guard let baseAddress = buffer.baseAddress else {
            return (
                prefix: UnsafeRawBufferPointer(start: nil, count: 0),
                aligned: UnsafeBufferPointer(start: nil, count: 0),
                suffix: UnsafeRawBufferPointer(start: nil, count: 0)
            )
        }

        let endAddress = baseAddress + buffer.count

        let alignedStart = min(endAddress, baseAddress.alignedUp(for: Dest.self))
        let ungroupedCount = (endAddress - alignedStart) / MemoryLayout<Dest>.stride
        let count = ungroupedCount - (ungroupedCount % groupSize)

        let suffixStart = alignedStart + count &* MemoryLayout<Dest>.stride

        return (
            prefix: UnsafeRawBufferPointer(start: baseAddress, count: alignedStart - baseAddress),
            aligned: UnsafeBufferPointer(start: alignedStart.bindMemory(to: Dest.self, capacity: count), count: count),
            suffix: UnsafeRawBufferPointer(start: suffixStart, count: endAddress - suffixStart)
        )
    }
}
