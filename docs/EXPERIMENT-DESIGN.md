# Experiment Design — Cross-Provider Differential Testing of FIPS 203/204/205 in Java

## Motivation

JDK 24 shipped built-in ML-KEM (JEP 496) and ML-DSA (JEP 497), so the Java
ecosystem now has at least two independent implementations of the NIST
post-quantum standards: the JDK's (`SunJCE`/`SUN`) and BouncyCastle's. When two
independent implementations of the same specification are fed identical inputs,
agreement is strong evidence of correctness and disagreement is a finding —
either a spec ambiguity or an implementation defect. This is the differential
testing methodology behind Wycheproof and frankencerts, applied here for the
first time (to our knowledge) to the post-quantum algorithms in a mainstream
language runtime.

## Research questions

- **RQ1 (interoperability):** Do the JDK and BouncyCastle agree on the valid
  case — do keys, ciphertexts, and signatures produced by one provider
  interoperate with the other?
- **RQ2 (rejection policy):** When fed structurally malformed or corrupted
  inputs, do the providers agree on accept vs. reject vs. exception?
- **RQ3 (triage):** For each divergence, is it a specification ambiguity or an
  implementation defect, and what is its security/robustness impact?

## Provider landscape (this JVM)

| scheme | providers | differential? |
|---|---|---|
| ML-KEM-512/768/1024 | SunJCE, BouncyCastle | yes |
| ML-DSA-44/65/87 | SUN, BouncyCastle | yes |
| SLH-DSA-* | BouncyCastle only | no (self-consistency only) |

The JDK does not ship SLH-DSA (FIPS 205) as of JDK 24, and liboqs-java requires
a native build not present here, so SLH-DSA is exercised for self-consistency
but cannot be differentially tested with two independent providers on this
platform. The harness discovers providers at runtime, so adding liboqs-java (or
a later JDK with SLH-DSA) automatically extends the differential.

## Experiments

### E1 — Portability (positive interoperability)
For every ordered provider pair (A, B) and every scheme, the harness measures:
- **public-key import:** can B decode A's X.509 `SubjectPublicKeyInfo`?
- **private-key import:** can B decode A's PKCS#8 `PrivateKeyInfo`?
- **functional interop:** (KEM) A generates a key, B encapsulates against A's
  re-imported public key, A decapsulates — do the shared secrets match?
  (SIG) A signs, B verifies with A's re-imported public key.

### E2 — Rejection (differential agreement matrix)
Structure-aware mutations of a valid artifact are fed to every provider and the
outcome recorded. The mutation set (deterministic, so inputs are byte-identical
where the methodology allows): single-bit flips (first/middle/last), high-bit
set, all-zeros, all-ones, truncate by one byte, truncate to half, extend by one
byte, extend by a block, and empty.

- **Signatures** use a *byte-identical* differential: because public keys
  interoperate (established in E1), one reference key and signature are generated
  on a reference provider and the reference public key is re-imported natively
  into every provider, which then verify the identical mutated signature bytes.
  Outcome ∈ {TRUE, FALSE, EXCEPTION}.
- **KEM ciphertexts** cannot use a byte-identical differential, because
  decapsulation needs the private key and private keys do not interoperate
  (an E1 finding). Each provider therefore uses its own key. To separate the
  decoder's throw policy from ML-KEM's inherent, probabilistic single-bit
  ciphertext malleability, each mutation is run over 8 fresh keys per provider
  and the throw rate is reported; agreement is compared on the policy *class*
  (throws vs. implicit-reject), not the probabilistic accept tally. FIPS 203
  mandates implicit rejection: a same-length invalid ciphertext must yield a
  pseudorandom secret, never an error.

## Methodological hazards (and how they are controlled)

Three artifacts were identified and eliminated during development; they are
recorded here because they are easy traps for anyone repeating this work.

1. **Shaded uber-jar breaks BouncyCastle.** Repackaging the *signed* BC jar into
   a shaded uber-jar invalidates its JCE provider signature, silently turning
   valid cross-provider operations into `NoSuchAlgorithmException`. All results
   must be produced on a clean classpath (`run.sh`), never the shaded jar.
2. **Cross-provider key reuse contaminates rejection tests.** Feeding one
   provider's private-key object to another provider's decapsulator throws for a
   key-interoperability reason, which masquerades as a rejection-policy
   divergence. Rejection tests use each provider's own key (KEM) or a natively
   re-imported public key (SIG).
3. **Probabilistic ciphertext malleability masquerades as divergence.** A single
   high-bit flip of an ML-KEM ciphertext byte is absorbed (yields the valid
   secret) with a parameter-set-dependent probability — an inherent property of
   ML-KEM's ciphertext compression, identical across conforming providers, not a
   divergence. Multi-trial aggregation and policy-class comparison remove it.

## Threats to validity

- Two providers on one platform; SLH-DSA and any third implementation
  (liboqs-java) are out of scope until available.
- Byte-level mutations are structure-aware but not exhaustive; they target
  decoder robustness classes, not full ACVP conformance (ACVP known-answer
  vectors are a complementary baseline for future work).
- Divergences are reproduced across all parameter sets and, for the headline
  findings, pinned by regression tests, but absolute exception types may change
  across library versions.
