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
import Crypto
import Foundation
import NIOCore
import NIOFoundationCompat
import Security
import XCTest

@testable import NIOSSH

/// The RSA key a client logs in with: signed by Security.framework, `rsa-sha2-512` only, never a host key.
final class RSAClientKeyTests: XCTestCase {
    /// A key that lives in memory only: `kSecAttrIsPermanent` is not set.
    private func makeKey(bits: Int = 2048) throws -> (key: SecKey, der: Data) {
        var error: Unmanaged<CFError>?
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: bits]
        let key = try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, &error))
        return (key, try XCTUnwrap(SecKeyCopyExternalRepresentation(key, &error) as Data?))
    }

    /// The content of each INTEGER in a DER SEQUENCE of integers, and where it starts.
    private func integers(in der: Data) -> [(offset: Int, bytes: [UInt8])] {
        let bytes = [UInt8](der)
        var index = 1
        func length() -> Int {
            defer { index += 1 }
            guard bytes[index] & 0x80 != 0 else { return Int(bytes[index]) }
            let count = Int(bytes[index] & 0x7F)
            defer { index += count }
            return bytes[(index + 1)...(index + count)].reduce(0) { $0 << 8 | Int($1) }
        }
        _ = length()
        var found: [(offset: Int, bytes: [UInt8])] = []
        while index < bytes.count {
            index += 1
            let count = length()
            found.append((index, Array(bytes[index..<(index + count)])))
            index += count
        }
        return found
    }

    private func string(_ buffer: inout ByteBuffer) throws -> [UInt8] {
        Array(try XCTUnwrap(buffer.readSSHString()).readableBytesView)
    }

    func testPublicKeyLineIsSSHRSA() throws {
        let der = try makeKey().der
        let line = String(openSSHPublicKey: try NIOSSHPrivateKey(rsaPKCS1DERRepresentation: der).publicKey)
        let fields = line.split(separator: " ")
        XCTAssertEqual(fields.count, 2)
        XCTAssertEqual(fields.first, "ssh-rsa")

        var blob = ByteBuffer(bytes: try XCTUnwrap(Data(base64Encoded: String(fields[1]))))
        // PKCS#1: version, n, e, …; both encodings write a minimal positive integer, so the bytes are equal.
        let numbers = integers(in: der)
        XCTAssertEqual(try string(&blob), Array("ssh-rsa".utf8))
        XCTAssertEqual(try string(&blob), numbers[2].bytes)
        XCTAssertEqual(try string(&blob), numbers[1].bytes)
        XCTAssertEqual(blob.readableBytes, 0)
    }

    func testUserAuthRequestNamesRSASHA2512() throws {
        let (secKey, der) = try makeKey()
        let key = try NIOSSHPrivateKey(rsaPKCS1DERRepresentation: der)
        let session = ByteBuffer(bytes: Array(0..<32))
        let offer = NIOSSHUserAuthenticationOffer(
            username: "ops",
            serviceName: "",
            offer: .privateKey(.init(privateKey: key))
        )
        var buffer = ByteBuffer()
        _ = buffer.writeUserAuthRequestMessage(try .init(request: offer, sessionID: session))

        XCTAssertEqual(try string(&buffer), Array("ops".utf8))
        XCTAssertEqual(try string(&buffer), Array("ssh-connection".utf8))
        XCTAssertEqual(try string(&buffer), Array("publickey".utf8))
        XCTAssertEqual(buffer.readInteger(as: UInt8.self), 1)
        XCTAssertEqual(try string(&buffer), Array("rsa-sha2-512".utf8))
        let blob = try string(&buffer)
        var blobReader = ByteBuffer(bytes: blob)
        XCTAssertEqual(try string(&blobReader), Array("ssh-rsa".utf8))
        var signature = ByteBuffer(bytes: try string(&buffer))
        XCTAssertEqual(try string(&signature), Array("rsa-sha2-512".utf8))
        let signatureBytes = Data(try string(&signature))
        XCTAssertEqual(signatureBytes.count, 256)
        XCTAssertEqual(buffer.readableBytes, 0)

        // The signed data, built here byte for byte (RFC 4252 §7), not read back from the implementation.
        var signed = ByteBuffer()
        signed.writeSSHString(Array(0..<32) as [UInt8])
        signed.writeInteger(UInt8(50))
        for field in ["ops", "ssh-connection", "publickey"] { signed.writeSSHString(field.utf8) }
        signed.writeInteger(UInt8(1))
        signed.writeSSHString("rsa-sha2-512".utf8)
        signed.writeSSHString(blob)
        XCTAssertTrue(
            SecKeyVerifySignature(
                try XCTUnwrap(SecKeyCopyPublicKey(secKey)),
                .rsaSignatureMessagePKCS1v15SHA512,
                Data(signed.readableBytesView) as CFData,
                signatureBytes as CFData,
                nil
            )
        )
    }

    func testRefusesSmallKey() throws {
        let der = try makeKey(bits: 1024).der
        XCTAssertThrowsError(try NIOSSHPrivateKey(rsaPKCS1DERRepresentation: der)) {
            XCTAssertEqual(($0 as? NIOSSHError)?.type, .invalidKeySize)
        }
    }

    func testRefusesKeyThatCannotSign() throws {
        var der = try makeKey().der
        // version, n, e, d, p, …
        let prime = integers(in: der)[4]
        der[der.startIndex + prime.offset + prime.bytes.count / 2] ^= 0x01
        XCTAssertThrowsError(try NIOSSHPrivateKey(rsaPKCS1DERRepresentation: der))
    }

    func testRefusesBytesThatAreNoKey() {
        XCTAssertThrowsError(try NIOSSHPrivateKey(rsaPKCS1DERRepresentation: Data()))
        XCTAssertThrowsError(try NIOSSHPrivateKey(rsaPKCS1DERRepresentation: Data("not a key".utf8)))
    }

    func testHostKeyBlobStaysUnknown() throws {
        let key = try NIOSSHPrivateKey(rsaPKCS1DERRepresentation: makeKey().der)
        var buffer = ByteBuffer()
        buffer.writeSSHHostKey(key.publicKey)
        XCTAssertThrowsError(try buffer.readSSHHostKey()) {
            XCTAssertEqual(($0 as? NIOSSHError)?.type, .unknownPublicKey)
        }
    }

    func testRSASignatureStaysUnknown() throws {
        for algorithm in ["ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"] {
            var buffer = ByteBuffer()
            buffer.writeSSHString(algorithm.utf8)
            buffer.writeSSHString([UInt8](repeating: 1, count: 256))
            XCTAssertThrowsError(try buffer.readSSHSignature()) {
                XCTAssertEqual(($0 as? NIOSSHError)?.type, .unknownSignature)
            }
        }
    }

    func testIsNeverAHostKey() throws {
        let key = try NIOSSHPrivateKey(rsaPKCS1DERRepresentation: makeKey().der)
        XCTAssertEqual(key.hostKeyAlgorithms, [])
        XCTAssertThrowsError(try key.sign(digest: SHA512.hash(data: Data("hash".utf8))))
        XCTAssertFalse(SSHKeyExchangeStateMachine.supportedServerHostKeyAlgorithms.contains { $0.contains("rsa") })
    }
}
#endif
