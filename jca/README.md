# jca

Examples for the JCA, JCE and JSSE APIs (JDK 27), run with the JDK's providers and with Bouncy Castle
registered as `"BC"`. Every example is a self-contained JUnit test under
`src/test`; the module ships nothing.

## Layout

| Package (`src/test/java/com/github/jinahya/`) | What it covers |
|---|---|
| `javax_/crypto` | `KEMTest`: ML-KEM (FIPS 203) on SunJCE and BC, then HKDF. `KeyAgreementTest`, `CipherTest`: DH, ECDH, XDH and RSA-OAEP key transport, which ML-KEM replaces |
| `java_/security` | `SignatureTest`: ML-DSA (FIPS 204), SLH-DSA (FIPS 205), HSS/LMS (SP 800-208), and the RSA, ECDSA, EdDSA and DSA signatures they replace |
| `javax_/net/ssl` | `SSLParametersTest`: TLS 1.3 hybrid key exchange (X25519MLKEM768, ...) against classical groups |
| `junit/platform/launcher` | `BouncyCastleProviderSessionListener`: appends Bouncy Castle (test scope) after the JDK's providers, for comparison |

The marker annotations (`@FIPS_203`, `@FIPS_204`, `@FIPS_205`, `@SP_800_208`, `@CNSA_20`) come from the
`annotation` module.

The trailing underscore in `java_` / `javax_` keeps the package names legal while mirroring the JDK's.

## Run

```sh
../mvnw test
```
