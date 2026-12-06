import Compression
import Foundation

/// RFC 1950 zlib wrapper around raw DEFLATE.
///
/// Apple's `COMPRESSION_ZLIB` is raw DEFLATE, not the zlib wrapper. Status lists use the
/// wrapper: a 2-byte header, raw DEFLATE, and an Adler-32 trailer. The output buffer grows
/// as the stream produces bytes. Inflation still stops at `maxBytes`. Filling that limit
/// before the stream ends is an error, including `written == maxBytes` with input left.
@_spi(Testing)
public func inflateZlib(_ compressed: Data, maxBytes: Int) throws -> Data {
    guard maxBytes > 0 else {
        throw WalletError(code: "malformed", message: "decompressed status list exceeds the size cap")
    }
    guard compressed.count >= 6 else {
        throw WalletError(code: "malformed", message: "status list is not valid zlib data")
    }
    try validateZlibHeader(compressed)
    let trailer = compressed.suffix(4)
    let deflate = Data(compressed.dropFirst(2).dropLast(4))
    let raw = try processRawDeflate(deflate, operation: COMPRESSION_STREAM_DECODE, limit: maxBytes, failure: "status list is not valid zlib data")
    guard trailer.elementsEqual(adler32Bytes(raw)) else {
        throw WalletError(code: "malformed", message: "status list is not valid zlib data")
    }
    return raw
}

@_spi(Testing)
public func deflateZlib(_ source: Data) throws -> Data {
    var wrapped = Data([0x78, 0x9C])
    wrapped.append(try processRawDeflate(source, operation: COMPRESSION_STREAM_ENCODE, limit: nil, failure: "could not compress the status list"))
    wrapped.append(adler32Bytes(source))
    return wrapped
}

private func processRawDeflate(_ input: Data, operation: compression_stream_operation, limit: Int?, failure: String) throws -> Data {
    let placeholder = UnsafeMutablePointer<UInt8>.allocate(capacity: 1)
    defer { placeholder.deallocate() }
    var stream = compression_stream(dst_ptr: placeholder, dst_size: 0, src_ptr: UnsafePointer(placeholder), src_size: 0, state: nil)
    guard compression_stream_init(&stream, operation, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else {
        throw WalletError(code: "malformed", message: failure)
    }
    defer { compression_stream_destroy(&stream) }
    let source = UnsafeMutablePointer<UInt8>.allocate(capacity: max(input.count, 1))
    defer { source.deallocate() }
    if !input.isEmpty {
        input.withUnsafeBytes { raw in
            source.update(from: raw.bindMemory(to: UInt8.self).baseAddress!, count: input.count)
        }
    }
    stream.src_ptr = UnsafePointer(source)
    stream.src_size = input.count

    let chunkSize = 8 * 1024
    let chunk = UnsafeMutablePointer<UInt8>.allocate(capacity: chunkSize)
    defer { chunk.deallocate() }
    var output = Data()
    while true {
        let room: Int
        if let limit {
            let remaining = limit - output.count
            if remaining <= 0 {
                throw WalletError(code: "malformed", message: "decompressed status list exceeds the size cap")
            }
            room = min(chunkSize, remaining)
        } else {
            room = chunkSize
        }
        stream.dst_ptr = chunk
        stream.dst_size = room
        let status = compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
        let wrote = room - stream.dst_size
        if wrote > 0 {
            output.append(chunk, count: wrote)
        }
        if status == COMPRESSION_STATUS_END {
            guard stream.src_size == 0 else { throw WalletError(code: "malformed", message: failure) }
            return output
        }
        if let limit, output.count >= limit {
            throw WalletError(code: "malformed", message: "decompressed status list exceeds the size cap")
        }
        if status != COMPRESSION_STATUS_OK || wrote == 0 {
            throw WalletError(code: "malformed", message: failure)
        }
    }
}

private func validateZlibHeader(_ data: Data) throws {
    let cmf = Int(data[0])
    let flg = Int(data[1])
    let method = cmf & 0x0F
    let info = (cmf >> 4) & 0x0F
    guard method == 8, info <= 7, (cmf * 256 + flg) % 31 == 0, (flg >> 5) & 1 == 0 else {
        throw WalletError(code: "malformed", message: "status list is not valid zlib data")
    }
}

private func adler32Bytes(_ data: Data) -> Data {
    var s1: UInt32 = 1
    var s2: UInt32 = 0
    for byte in data {
        s1 = (s1 + UInt32(byte)) % 65521
        s2 = (s2 + s1) % 65521
    }
    let value = (s2 << 16) | s1
    return Data([
        UInt8((value >> 24) & 0xFF),
        UInt8((value >> 16) & 0xFF),
        UInt8((value >> 8) & 0xFF),
        UInt8(value & 0xFF),
    ])
}
