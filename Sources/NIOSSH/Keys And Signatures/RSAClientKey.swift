//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

#if canImport(Security)
import Foundation
import Security

/// An RSA private key a client authenticates with, signed by Security.framework with `rsa-sha2-512` (RFC 8332).
///
/// It is deliberately client-only: RSA host keys and RSA signatures from a peer stay unknown to the readers, and
/// SHA-1 (`ssh-rsa` as a signature algorithm) is never used.
///
/// `@unchecked Sendable`: `SecKey` is an immutable object whose operations are safe from any thread, and the other
/// fields are values.
internal struct RSAClientKey: @unchecked Sendable {
    private static let supportedBits = 2048...8192
    private static let algorithm = SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA512

    private let key: SecKey
    /// The public exponent and the modulus, big-endian.
    let publicExponent: Data
    let modulus: Data

    /// The key lives in memory only: `SecKeyCreateWithData` adds nothing to a keychain.
    init(pkcs1DERRepresentation der: Data) throws {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate,
        ]
        guard let key = SecKeyCreateWithData(der as CFData, attributes as CFDictionary, nil),
            let publicKey = SecKeyCopyPublicKey(key),
            let publicDER = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
            let numbers = Self.publicNumbers(pkcs1DER: publicDER)
        else {
            throw NIOSSHError.invalidRSAKey
        }
        let bits = numbers.modulus.count * 8 - (numbers.modulus.first?.leadingZeroBitCount ?? 0)
        guard Self.supportedBits.contains(bits) else {
            throw NIOSSHError.invalidKeySize
        }
        self.key = key
        self.modulus = numbers.modulus
        self.publicExponent = numbers.exponent

        // Security does not check that the private numbers belong to the public ones. A trial signature does, so a
        // damaged key fails here and not as a refused login.
        let trial = Data("swift-nio-ssh RSA key check".utf8)
        guard let signature = try? self.sign(trial),
            SecKeyVerifySignature(publicKey, Self.algorithm, trial as CFData, signature as CFData, nil)
        else {
            throw NIOSSHError.invalidRSAKey
        }
    }

    func sign(_ bytes: Data) throws -> Data {
        guard let signature = SecKeyCreateSignature(self.key, Self.algorithm, bytes as CFData, nil) as Data? else {
            throw NIOSSHError.invalidRSAKey
        }
        return signature
    }

    /// The numbers of a PKCS#1 `RSAPublicKey`: SEQUENCE { INTEGER modulus, INTEGER publicExponent }, without
    /// leading zero bytes. nil for anything else.
    private static func publicNumbers(pkcs1DER: Data) -> (modulus: Data, exponent: Data)? {
        var outer = pkcs1DER[...]
        guard var body = Self.element(tag: 0x30, from: &outer), outer.isEmpty,
            let modulus = Self.element(tag: 0x02, from: &body),
            let exponent = Self.element(tag: 0x02, from: &body), body.isEmpty
        else {
            return nil
        }
        return (Data(modulus.drop { $0 == 0 }), Data(exponent.drop { $0 == 0 }))
    }

    /// Takes one DER element with a definite length of at most four length bytes.
    private static func element(tag: UInt8, from bytes: inout Data.SubSequence) -> Data.SubSequence? {
        guard bytes.popFirst() == tag, let first = bytes.popFirst() else { return nil }
        var length = Int(first)
        if first & 0x80 != 0 {
            let count = Int(first & 0x7F)
            guard (1...4).contains(count), bytes.count >= count else { return nil }
            length = bytes.prefix(count).reduce(0) { $0 << 8 | Int($1) }
            bytes = bytes.dropFirst(count)
        }
        guard bytes.count >= length else { return nil }
        defer { bytes = bytes.dropFirst(length) }
        return bytes.prefix(length)
    }
}

extension NIOSSHPrivateKey {
    /// Create a private key for user authentication from an RSA key of 2048 to 8192 bits.
    ///
    /// The key signs with `rsa-sha2-512` only. It cannot be used as a server's host key.
    ///
    /// - parameters:
    ///     - rsaPKCS1DERRepresentation: The key as a PKCS#1 `RSAPrivateKey` in DER.
    public init(rsaPKCS1DERRepresentation der: Data) throws {
        self.init(rsaClientKey: try RSAClientKey(pkcs1DERRepresentation: der))
    }
}
#endif
