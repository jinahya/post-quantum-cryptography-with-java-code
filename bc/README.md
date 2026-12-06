# bc

Examples for Bouncy Castle LTS (`bcprov-lts8on`; version from `bc-lts8on-bom`, test scope).
Every example is a self-contained JUnit test under `src/test`; the module ships nothing.

Bouncy Castle is used through its own (lightweight) API, without the JCA.

Bouncy Castle FIPS is not used: its PQC (`bcpqc-fips`) is not certified, and the certified module approves LMS but not ML-KEM, ML-DSA or SLH-DSA.

## Layout

| Package (`src/test/java/com/github/jinahya/`) | What it covers |
|---|---|
| `org_/bouncycastle/crypto/kems` | `MLKEMTest`: ML-KEM (FIPS 203) with `MLKEMGenerator` / `MLKEMExtractor` |
| `org_/bouncycastle/crypto/signers` | `MLDSATest`, `SLHDSATest`: ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) |
| `org_/bouncycastle/pqc/crypto/lms` | `HSSTest`: HSS/LMS (SP 800-208), stateful hash-based signatures |

The trailing underscore in `org_` mirrors Bouncy Castle's package names.

## Run

```sh
../mvnw test
```
