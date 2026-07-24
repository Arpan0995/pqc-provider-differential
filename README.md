# pqc-provider-differential

**Do the independent Java implementations of the NIST post-quantum standards
agree?** A differential conformance study of ML-KEM (FIPS 203), ML-DSA
(FIPS 204), and SLH-DSA (FIPS 205) across the JDK 24 built-in providers
(`SunJCE`/`SUN`, JEP 496/497) and BouncyCastle 1.85: identical valid and
structure-aware malformed inputs are fed to every provider, an accept/reject
agreement matrix is built, and each divergence is triaged as spec ambiguity or
implementation defect.

## Why

Two independent implementations of one specification are a free oracle: where
they agree, that's strong evidence of correctness; where they disagree, it's a
finding. JDK 24 made this possible for post-quantum crypto by shipping built-in
ML-KEM and ML-DSA alongside BouncyCastle. This is, to our knowledge, the first
published differential/conformance study of FIPS 203/204 in a mainstream
language runtime.

## Headline findings (July 2026 run)

- **PQ private keys don't port from BouncyCastle to the JDK.** A BC-generated
  ML-KEM or ML-DSA PKCS#8 private key fails to import into the JDK
  (`InvalidKeySpecException`); the JDK's import into BC fine. The encodings
  differ (ML-DSA-65 priv: 4,098 B BC vs 4,060 B JDK). Public keys and signatures
  interoperate fully both ways — it is private keys, one direction, that break.
- **The providers disagree on rejecting a malformed ML-DSA signature.** On a
  byte-identical differential the JDK `SUN` provider throws `SignatureException`
  on structurally malformed signatures (truncated, extended, empty, …) where
  BouncyCastle returns `false` — a portability and DoS-surface hazard for code
  that verifies untrusted signatures. Reproduces on all three ML-DSA sets.
  **A third provider settles which side is the outlier:** the Amazon Corretto
  Crypto Provider (ACCP 2.5.0, AWS-LC lineage) agrees with BouncyCastle and
  returns `false`, so `SUN` is alone in throwing — across two independent
  implementation lineages. 21 divergent rows; see
  [threeway-accp/](threeway-accp/README.md).
- **Both providers correctly implement ML-KEM implicit rejection** (FIPS 203) —
  a positive conformance result, including the same inherent single-bit
  ciphertext malleability rate.

Three apparent divergences were traced to test artifacts and **excluded** — a
shaded-jar breaking the signed BC provider, cross-provider key reuse, and
probabilistic ML-KEM ciphertext malleability. The methodology section documents
each, because they are easy traps.

Full analysis: [results/FINDINGS.md](results/FINDINGS.md).
Method and hazards: [docs/EXPERIMENT-DESIGN.md](docs/EXPERIMENT-DESIGN.md).

## What's here

| experiment | question | output |
|---|---|---|
| **E1** portability | do keys/signatures/ciphertexts interoperate across providers? | `results/kem-portability.csv`, `sig-portability.csv` |
| **E2** rejection | do providers agree on accept/reject/exception for malformed inputs? | `results/kem-rejection.csv`, `sig-rejection.csv` |

Runtime provider discovery (`Scheme`), structure-aware mutations (`Mutators`),
and a byte-identical signature differential plus a multi-trial own-key KEM
differential. Verified divergences are pinned by regression tests
(`DifferentialInvariantsTest`).

## Run it

Requires JDK 24+ (for the built-in ML-KEM/ML-DSA providers) and Maven.

```bash
./run.sh          # builds and runs on a CLEAN classpath
# or: ./run.sh kem   |   ./run.sh sig
```

**Important:** run on a clean classpath (as `run.sh` does), never the shaded
uber-jar. Repackaging the *signed* BouncyCastle jar invalidates its JCE
registration and silently turns valid cross-provider results into spurious
failures — itself one of the documented methodology traps.

## Scope notes

The main Maven harness covers two providers on one platform. SLH-DSA is
BouncyCastle-only on JDK 24, so it is exercised for self-consistency but not
differentially; adding liboqs-java (a native build) would bring SLH-DSA into
3-way scope — the harness discovers providers at runtime, so no code change is
needed. A third provider *is* now covered for the ML-DSA verify-rejection
question specifically, by the standalone [threeway-accp/](threeway-accp/README.md)
programs (ACCP is native and platform-specific, so it is kept out of the
portable Maven build). The
mutations target decoder robustness, complementary to (not a replacement for)
NIST ACVP known-answer conformance vectors.

## Related work in this series

- [pqc-decode-fuzzing](https://github.com/Arpan0995/pqc-decode-fuzzing) — the
  decode/verify robustness fuzzing whose mutation approach this study reuses
- [pqc-cert-compression](https://github.com/Arpan0995/pqc-cert-compression) —
  PQ certificate-size mitigation limits
- [pqc-jose-token-limits](https://github.com/Arpan0995/pqc-jose-token-limits) —
  PQ signatures vs the token plumbing of web backends
- [pqc-hbs-state-management](https://github.com/Arpan0995/pqc-hbs-state-management) —
  XMSS/LMS state management under faults

## License

Apache-2.0
