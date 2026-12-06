# bc

Examples for Bouncy Castle LTS (`bcprov-lts8on`, `bcpkix-lts8on`; versions from `bc-lts8on-bom`, test scope).
Every example is a self-contained JUnit test under `src/test`; the module ships nothing.

Bouncy Castle is used through the JCA with the provider passed explicitly:

```java
KeyPairGenerator.getInstance("ML-DSA", new BouncyCastleProvider())
```

No `Security.addProvider`. Bouncy Castle FIPS is not used: its PQC (`bcpqc-fips`) is not certified, and the
certified module approves LMS but not ML-KEM, ML-DSA or SLH-DSA.

## Layout

| Package (`src/test/java/com/github/jinahya/`) | What it covers |
|---|---|
| `pqc/bc` | `BcPqcSmokeTest`: ML-KEM key generation, ML-DSA and SLH-DSA sign and verify |

## Run

```sh
../mvnw test
```
