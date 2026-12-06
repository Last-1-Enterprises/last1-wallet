import Foundation

func mnemonicToSeed(_ mnemonic: String) throws -> Data {
    let normalized = try require24(mnemonic)
    let password = Data(normalized.utf8)
    let salt = Data("mnemonic".utf8)
    return try pbkdf2SHA512(password: password, salt: salt, iterations: 2048, outputLength: 64)
}

/// BIP-39 seed used as the HKDF input for a phrase backup bundle.
/// This is not the phrase, and it is not the per-bundle AES key.
public func bip39BackupSeed(phrase: String) throws -> Data {
    let seed = try mnemonicToSeed(phrase)
    guard seed.count == 64 else {
        throw WalletError(code: "malformed", message: "backup seed must be 64 bytes")
    }
    return seed
}

public func generateRecoveryPhrase() throws -> String {
    let entropy = randomBytes(32)
    return try entropyToMnemonic(entropy)
}

private func require24(_ phrase: String) throws -> String {
    let normalized = phrase.decomposedStringWithCompatibilityMapping.trimmingCharacters(in: .whitespacesAndNewlines)
    let words = normalized.split(whereSeparator: { $0.isWhitespace }).map(String.init)
    guard words.count == 24 else {
        throw WalletError(code: "checksum", message: "backup recovery phrases are 24 words")
    }
    _ = try mnemonicToEntropy(words.joined(separator: " "))
    return words.joined(separator: " ")
}

private func entropyToMnemonic(_ entropy: Data) throws -> String {
    let checksumBits = try checksumLength(entropy.count)
    let hash = sha256(entropy)
    let checksum = String(String(hash[0], radix: 2).leftPad(to: 8).prefix(checksumBits))
    let bits = bytesToBits(entropy) + checksum
    var words: [String] = []
    var offset = bits.startIndex
    while offset < bits.endIndex {
        let end = bits.index(offset, offsetBy: 11)
        let index = Int(bits[offset..<end], radix: 2) ?? -1
        guard bip39English.indices.contains(index) else {
            throw WalletError(code: "malformed", message: "mnemonic index was out of range")
        }
        words.append(bip39English[index])
        offset = end
    }
    return words.joined(separator: " ")
}

private func mnemonicToEntropy(_ mnemonic: String) throws -> Data {
    let words = mnemonic.split(whereSeparator: { $0.isWhitespace }).map(String.init)
    guard [12, 15, 18, 21, 24].contains(words.count) else {
        throw WalletError(code: "checksum", message: "recovery phrase word count is invalid")
    }
    var bits = ""
    for word in words {
        guard let index = bip39WordIndex[word] else {
            throw WalletError(code: "checksum", message: "recovery phrase has a word that is not in the English list")
        }
        bits += String(index, radix: 2).leftPad(to: 11)
    }
    let checksumBits = bits.count / 33
    let entropyBits = String(bits.prefix(bits.count - checksumBits))
    let entropy = try bitsToBytes(entropyBits)
    let hash = sha256(entropy)
    let expected = String(hash[0], radix: 2).leftPad(to: 8).prefix(checksumBits)
    guard expected == bits.suffix(checksumBits) else {
        throw WalletError(code: "checksum", message: "recovery phrase checksum is invalid")
    }
    return entropy
}

private let bip39WordIndex: [String: Int] = {
    Dictionary(uniqueKeysWithValues: bip39English.enumerated().map { ($1, $0) })
}()

private func checksumLength(_ byteLength: Int) throws -> Int {
    guard [16, 20, 24, 28, 32].contains(byteLength) else {
        throw WalletError(code: "malformed", message: "entropy length is invalid")
    }
    return (byteLength * 8) / 32
}

private func bytesToBits(_ bytes: Data) -> String {
    bytes.map { String($0, radix: 2).leftPad(to: 8) }.joined()
}

private func bitsToBytes(_ bits: String) throws -> Data {
    guard bits.count % 8 == 0 else { throw WalletError(code: "malformed", message: "entropy bit length is invalid") }
    var out = Data()
    var offset = bits.startIndex
    while offset < bits.endIndex {
        let end = bits.index(offset, offsetBy: 8)
        guard let byte = UInt8(bits[offset..<end], radix: 2) else {
            throw WalletError(code: "malformed", message: "entropy bit length is invalid")
        }
        out.append(byte)
        offset = end
    }
    return out
}

private extension String {
    func leftPad(to width: Int) -> String {
        guard count < width else { return self }
        return String(repeating: "0", count: width - count) + self
    }
}
