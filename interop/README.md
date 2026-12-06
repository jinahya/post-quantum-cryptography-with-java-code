# interop

Interoperability between the JDK's built-in provider (JDK 27) and other languages and tools. The Java side uses
the JDK provider only; the other side runs as an external process through `ProcessBuilder`. No build tool or
Maven plugin is involved: each program is a single file run by its own CLI.

A test class is skipped (JUnit assumption) when its tool is missing, too old, or has no PQC on the platform.

## Classes

All in `com.github.jinahya.pqc.interop`. Programs are under `src/test/<lang>`.

| Class | Other side | Program | Algorithm | Keys |
|---|---|---|---|---|
| `OpenSslMlDsaInteropTest` | OpenSSL 3.5+ | `openssl` CLI | ML-DSA-65 | DER |
| `OpenSslMlKemInteropTest` | OpenSSL 3.5+ | `openssl` CLI | ML-KEM-768 | DER |
| `OpenSslTlsHybridInteropTest` | OpenSSL 3.5+ | `openssl s_server` / `s_client` | TLS 1.3 `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` (RFC 10024) | – |
| `NodeMlDsaInteropTest` | Node.js 24.6+ `node:crypto` | `node/mldsa.mjs` | ML-DSA-65 | DER |
| `NodeMlKemInteropTest` | Node.js 24.7+ `node:crypto` | `node/mlkem.mjs` | ML-KEM-768 | DER |
| `SwiftMlDsaInteropTest` | CryptoKit, macOS 26+ | `swift/MLDSA.swift` | ML-DSA-65 | raw |
| `SwiftMlKemInteropTest` | CryptoKit, macOS 26+ | `swift/MLKEM.swift` | ML-KEM-768 | raw |
| `GoMlDsaInteropTest` | Go 1.27+ `crypto/mldsa`, `crypto/x509` | `go/mldsa/main.go` | ML-DSA-65 | DER |
| `GoMlKemInteropTest` | Go 1.24+ `crypto/mlkem` | `go/mlkem/main.go` | ML-KEM-768 | raw |
| `DotNetMlDsaInteropTest` | .NET 10+ `MLDsa` | `dotnet/MlDsa.cs` | ML-DSA-65 | DER |
| `DotNetMlKemInteropTest` | .NET 10+ `MLKem` | `dotnet/MlKem.cs` | ML-KEM-768 | DER |

Each algorithm class checks three things: the other side produces and the JDK consumes, the JDK produces and the
other side consumes, and private keys (or seeds) generated on one side are used on the other.

- **DER**: public keys as X.509 `SubjectPublicKeyInfo`, private keys as PKCS #8 (the JDK, Node.js and Go write
  the seed-only form).
- **raw**: the other side has no DER encoding, so the test adds or removes the fixed DER header itself
  (RFC 9935 for ML-KEM, RFC 9881 for ML-DSA).

SLH-DSA is not covered: the JDK has no SLH-DSA.

## Tools

| Tool | macOS (Homebrew) | Notes |
|---|---|---|
| OpenSSL 3.5+ | `brew install openssl` | |
| Node.js 24.7+ | `brew install node` | |
| Swift with CryptoKit | Xcode or Command Line Tools | macOS 26+ only |
| Go 1.27+ | `brew install go` | |
| .NET 10+ | `brew install dotnet` | macOS has no ML-KEM / ML-DSA in .NET; run on Linux with OpenSSL 3.5+ or Windows 11 24H2+ |

## Run

```sh
../mvnw test                          # all; missing tools skip
../mvnw test -Dtest='OpenSsl*'        # one tool
../mvnw test -DexcludedGroups=interop # skip every interop test
```
