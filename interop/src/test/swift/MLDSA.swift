// ML-DSA-65 with CryptoKit (macOS 26 or later), run as a script: swift MLDSA.swift <command> <dir>
//
//   keygen  writes public.raw (public key, 1952 bytes) and seed.raw (private key seed, 32 bytes)
//   sign    reads seed.raw and message; writes signature
//   verify  reads public.raw, message and signature; exits with 1 unless verified
//
// CryptoKit has no SPKI or PKCS #8 encoding; keys travel as raw bytes.
import CryptoKit
import Foundation

let arguments = CommandLine.arguments
let command = arguments[1]
let dir = URL(fileURLWithPath: arguments[2])
func read(_ name: String) throws -> Data { try Data(contentsOf: dir.appendingPathComponent(name)) }
func write(_ data: Data, _ name: String) throws { try data.write(to: dir.appendingPathComponent(name)) }

switch command {
case "keygen":
    let privateKey = try MLDSA65.PrivateKey()
    try write(privateKey.publicKey.rawRepresentation, "public.raw")
    try write(privateKey.seedRepresentation, "seed.raw")
case "sign":
    let privateKey = try MLDSA65.PrivateKey(seedRepresentation: try read("seed.raw"), publicKey: nil)
    try write(try privateKey.signature(for: try read("message")), "signature")
case "verify":
    let publicKey = try MLDSA65.PublicKey(rawRepresentation: try read("public.raw"))
    let verified = publicKey.isValidSignature(try read("signature"), for: try read("message"))
    print(verified ? "verified" : "not verified")
    exit(verified ? 0 : 1)
default:
    FileHandle.standardError.write(Data("unknown command: \(command)\n".utf8))
    exit(2)
}
