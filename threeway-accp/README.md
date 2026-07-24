# Three-way ML-DSA verify differential: BC vs JDK `SUN` vs ACCP (AWS-LC)

Extends the BC-vs-JDK malformed-signature rejection divergence
(E2 / `results/sig-rejection.csv`, and bc-java issue
[#2367](https://github.com/bcgit/bc-java/issues/2367)) to a **third independent
ML-DSA implementation**: the Amazon Corretto Crypto Provider (ACCP), which is
built on AWS-LC.

**Result: ACCP agrees with BouncyCastle - the JDK `SUN` provider is the sole
outlier.** On structurally malformed ML-DSA signatures, BC and ACCP both return
`false` from `Signature.verify()`; `SUN` throws `SignatureException`. 21
class-level divergences (7 structural mutations × 3 parameter sets). The two
agreeing providers span independent code lineages (BC's own pure-Java code and
AWS-LC's C), which is the point of adding the third data point: uniform-`false`
is not a BouncyCastle idiosyncrasy.

Signatures that are well-formed but wrong (`flip-first-bit`, `zero-all`, i.e.
decodable-but-invalid) agree across all three - `false` everywhere. The
divergence is confined to inputs that fail structural decoding.

| mutation | BC 1.85 | JDK `SUN` | ACCP 2.5.0 |
|---|---|---|---|
| valid | TRUE | TRUE | TRUE |
| truncate-1, truncate-half | FALSE | `SignatureException` | FALSE |
| extend-1, extend-block | FALSE | `SignatureException` | FALSE |
| flip-last-bit | FALSE | `SignatureException` | FALSE |
| ones-all | FALSE | `SignatureException` | FALSE |
| empty | FALSE | `SignatureException` | FALSE |
| flip-first-bit, zero-all (decodable, wrong) | FALSE | FALSE | FALSE |

Verbatim run output: [results/threeway-output.txt](results/threeway-output.txt).

## Provenance - why this is not a silent-fallback artifact

Cross-provider studies fail most often because a `Signature` request quietly
falls through to a different provider, or because one provider's key object is
reused across providers (both are documented traps in
[docs/EXPERIMENT-DESIGN.md](../docs/EXPERIMENT-DESIGN.md)). `Verify3.java`
pins this down by printing, per provider, the provider actually servicing the
`Signature` and `KeyFactory`, plus the concrete key class
([results/provenance-output.txt](results/provenance-output.txt)):

| requested | Signature serviced by | public key class |
|---|---|---|
| BC | BC | `org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPublicKey` |
| SUN | SUN | `sun.security.x509.NamedX509Key` |
| AmazonCorrettoCryptoProvider | AmazonCorrettoCryptoProvider | `com.amazon.corretto.crypto.provider.EvpMlDsaPublicKey` |

Three distinct native key classes, each verify serviced by the requested
provider - no fallback, no key reuse. The public key is re-imported into each
provider from the same X.509 SPKI bytes.

Incidental interop positive: the BC↔ACCP pairing works in both directions -
forward in the three-way run itself (the `valid` rows: ACCP verifies the
BC-generated key + signature, `TRUE`), and reverse via `ReverseInterop.java`
(an ACCP-generated ML-DSA key + signature verifies under BC, `true`). The
divergence is purely in rejection behaviour, not in encoding or
interoperability.

## Environment (as run 2026-07-24; identical output to the original 2026-07-23 run)

- macOS, Darwin arm64 (Apple Silicon)
- JDK: `openjdk version "26.0.1" 2026-04-21`, Temurin-26.0.1+8
- BouncyCastle: `bcprov-jdk18on-1.85.jar`
  sha256 `20af26bf6060bb8005cc2389916812c1e0e998dc48d2ced7131b89461b54cff7`
- ACCP: `AmazonCorrettoCryptoProvider v2.5.0` (self-reported via
  `Provider.getVersionStr()`, see [results/accp-probe-output.txt](results/accp-probe-output.txt));
  the exact jar is Maven Central's
  `software.amazon.cryptools:AmazonCorrettoCryptoProvider:2.5.0` with
  classifier `osx-aarch_64`, sha256
  `7db5fbcf222a70d84958c9b91921cc79854542d75ccd28bb310cada72796813f`
  (matches the `.jar.sha256` published on Central, so the artifact is
  independently verifiable)

The originally captured run (2026-07-23, reported in bc-java #2367) was
re-executed on 2026-07-24 and reproduced **byte-for-byte identical** output.

## Run it

ACCP is platform-specific (it ships native AWS-LC code), so the jar is not
vendored here. Fetch the classifier matching your platform, e.g. from Maven
Central: `software.amazon.cryptools:AmazonCorrettoCryptoProvider`.

```bash
javac -cp .:accp.jar:bcprov-jdk18on-1.85.jar *.java
J="java --enable-native-access=ALL-UNNAMED -cp .:accp.jar:bcprov-jdk18on-1.85.jar"
$J MlDsaThreeWay   # the differential
$J Verify3         # provenance check
$J ReverseInterop  # BC<->ACCP interop
$J Probe           # ACCP version + ML-DSA services
```

(`--enable-native-access=ALL-UNNAMED` silences the JDK's restricted-method
warnings when ACCP loads its native library; the results are identical
without it.)

Requires a JDK with built-in ML-DSA (JDK 24+, JEP 497) for the `SUN` arm.

These are standalone single-file programs rather than part of the Maven harness:
the third provider is native and platform-specific, so keeping it out of the
main build keeps `./run.sh` reproducible everywhere.

## Status

Reported upstream in bc-java
[#2367 (comment, 2026-07-23)](https://github.com/bcgit/bc-java/issues/2367#issuecomment-5054762101)
as evidence for documenting BC's uniform-`false` behaviour rather than changing
it. The converse question - whether the JDK `SUN` provider should align or
document its throwing behaviour - is on the OpenJDK security-dev list.
