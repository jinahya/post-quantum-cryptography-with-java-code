// ML-KEM-768 with CryptoKit (macOS 26 or later), run as a script: swift MLKEM.swift <command> <dir>
//
//   keygen  writes public.raw (encapsulation key, 1184 bytes) and seed.raw (private key seed, 64 bytes)
//   encap   reads public.raw; writes ciphertext and secret
//   decap   reads seed.raw and ciphertext; writes secret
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
    let privateKey = try MLKEM768.PrivateKey()
    try write(privateKey.publicKey.rawRepresentation, "public.raw")
    try write(privateKey.seedRepresentation, "seed.raw")
case "encap":
    let publicKey = try MLKEM768.PublicKey(rawRepresentation: try read("public.raw"))
    let result = try publicKey.encapsulate()
    try write(result.encapsulated, "ciphertext")
    try write(result.sharedSecret.withUnsafeBytes { Data($0) }, "secret")
case "decap":
    let privateKey = try MLKEM768.PrivateKey(seedRepresentation: try read("seed.raw"), publicKey: nil)
    let secret = try privateKey.decapsulate(try read("ciphertext"))
    try write(secret.withUnsafeBytes { Data($0) }, "secret")
default:
    FileHandle.standardError.write(Data("unknown command: \(command)\n".utf8))
    exit(2)
}
