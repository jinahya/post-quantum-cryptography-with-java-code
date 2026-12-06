# jca

Examples for the JCA, JCE and JSSE APIs (JDK 27), run with the JDK's providers and with Bouncy Castle
registered as `"BC"`. Every example is a self-contained JUnit test under
`src/test`; the module ships nothing.

## Layout

| Package (`src/test/java/com/github/jinahya/`) | What it covers |
|---|---|
| `java_/security`, `java_/security/cert`, `java_/security/spec` | `java.security` engine classes and specs: `KeyPairGenerator`, `KeyFactory`, `Signature`, `KeyStore`, `CertPath*`, `NamedParameterSpec`, ... |
| `javax_/crypto` | `javax.crypto` engine classes: `KEM`, `KDF`, `Cipher`, `KeyAgreement`, `Mac`, ... |
| `javax_/net/ssl` | JSSE: `SSLContext`, `SSLParameters`, key and trust manager factories |
| `javax_/security/auth/login`, `javax_/security/sasl`, `javax_/xml/crypto/dsig` | the remaining JCA standard-name services |
| `pqc` | PQC and replaced-algorithm tests (`SymmetricKeyTest`, `KeyDerivationTest`) |
| `pqc/jdk` | `JdkPqcSmokeTest`: ML-KEM and ML-DSA round trips |
| `pqc/annotation` | `@FIPS203`, `@FIPS204`, `@FIPS205`, `@SP800208`, `@CNSA20`: tag tests with the standard they exercise |
| `junit/platform/launcher` | `BouncyCastleProviderSessionListener`: appends Bouncy Castle (test scope) after the JDK's providers, for comparison |

The trailing underscore in `java_` / `javax_` keeps the package names legal while mirroring the JDK's.

## Run

```sh
../mvnw test
```
