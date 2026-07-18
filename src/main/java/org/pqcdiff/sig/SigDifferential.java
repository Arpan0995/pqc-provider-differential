package org.pqcdiff.sig;

import org.pqcdiff.core.Csv;
import org.pqcdiff.core.Providers;
import org.pqcdiff.core.Scheme;
import org.pqcdiff.mutate.Mutators;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;

/**
 * ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) differential tests.
 *
 * Portability (E1): for every ordered provider pair (A,B), can B decode A's
 * public and private key encodings, and does A's signature verify under B (with
 * A's public key re-imported into B)? Public and private key portability are
 * reported separately per direction.
 *
 * Rejection (E2): each provider signs with its OWN key and verifies a mutated
 * copy of its own signature. A conforming verifier returns false for a
 * content-corrupted signature and may throw for a structurally malformed
 * (e.g. truncated) one; the observable is {TRUE, FALSE, EXCEPTION} and we
 * compare the policy across providers. Using each provider's own key isolates
 * decoder policy from key-interoperability.
 */
public final class SigDifferential {

    private static final byte[] MESSAGE = "FIPS 204/205 differential test vector"
            .getBytes(StandardCharsets.UTF_8);

    private SigDifferential() {}

    public static void run(Path resultsDir) throws Exception {
        Providers.install();
        List<String> portability = new ArrayList<>();
        List<String> rejection = new ArrayList<>();

        for (Scheme s : Scheme.values()) {
            if (s.kind != Scheme.Kind.SIG) {
                continue;
            }
            List<String> provs = s.providers();
            System.out.printf("%n== %s  providers=%s ==%n", s.jcaName, provs);

            // ---- E1 portability ----
            for (String a : provs) {
                KeyPair kp = keyPair(s, a);
                byte[] sig = sign(s, a, kp.getPrivate(), MESSAGE);
                int pubLen = kp.getPublic().getEncoded().length;
                int privLen = kp.getPrivate().getEncoded().length;
                for (String b : provs) {
                    String pub = canDecodePublic(s, b, kp.getPublic().getEncoded()) ? "OK" : "FAIL";
                    String priv = canDecodePrivate(s, b, kp.getPrivate().getEncoded()) ? "OK" : "FAIL";
                    String verify = sigInterop(s, b, kp.getPublic(), sig);
                    portability.add(String.join(",", s.jcaName, a, b,
                            String.valueOf(pubLen), String.valueOf(privLen), pub, priv, verify));
                    System.out.printf("  %-4s->%-4s  pubkey=%-4s privkey=%-4s verify=%s%n",
                            a, b, pub, priv, verify);
                }
            }

            // ---- E2 rejection on a BYTE-IDENTICAL reference artifact ----
            // Public keys interoperate (verified in E1), so one reference key +
            // signature can be re-imported natively into every provider and the
            // identical mutated bytes fed to each -- a clean byte-identical
            // differential, unlike KEM decaps which needs the private key.
            String ref = provs.get(0);
            KeyPair refKp = keyPair(s, ref);
            byte[] refSig = sign(s, ref, refKp.getPrivate(), MESSAGE);
            byte[] refPk = refKp.getPublic().getEncoded();

            for (Mutators.Mutant mut : Mutators.all(refSig)) {
                List<String> outcomes = new ArrayList<>();
                for (String p : provs) {
                    outcomes.add(verifyReimported(s, p, refPk, mut.bytes()).name());
                }
                boolean agree = outcomes.stream().distinct().count() == 1;
                boolean anyAccept = outcomes.contains("TRUE");
                rejection.add(String.join(",", s.jcaName, "signature", mut.name(),
                        String.join("|", provs), String.join("|", outcomes),
                        String.valueOf(agree), String.valueOf(anyAccept)));
                if (!agree) {
                    System.out.printf("  DIVERGENCE sig/%s: %s -> %s%n", mut.name(), provs, outcomes);
                }
            }

            for (Mutators.Mutant mut : Mutators.all(refPk)) {
                List<String> outcomes = new ArrayList<>();
                for (String p : provs) {
                    outcomes.add(decodeVerify(s, p, mut.bytes(), refSig).name());
                }
                boolean agree = outcomes.stream().distinct().count() == 1;
                rejection.add(String.join(",", s.jcaName, "public-key", mut.name(),
                        String.join("|", provs), String.join("|", outcomes),
                        String.valueOf(agree), "false"));
                if (!agree) {
                    System.out.printf("  DIVERGENCE pk/%s: %s -> %s%n", mut.name(), provs, outcomes);
                }
            }
        }

        Csv.write(resultsDir.resolve("sig-portability.csv"),
                "scheme,from,to,pub_len,priv_len,pubkey_import,privkey_import,verify", portability);
        Csv.write(resultsDir.resolve("sig-rejection.csv"),
                "scheme,target,mutation,providers,outcomes,agree,any_accept", rejection);
    }

    private enum Outcome { TRUE, FALSE, EXCEPTION }

    /** Re-import the reference public key natively into the provider, then verify the bytes. */
    private static Outcome verifyReimported(Scheme s, String provider, byte[] pkBytes, byte[] sig) {
        try {
            PublicKey pk = KeyFactory.getInstance(s.keyFactoryName(), provider)
                    .generatePublic(new X509EncodedKeySpec(pkBytes));
            return verify(s, provider, pk, MESSAGE, sig);
        } catch (Exception e) {
            return Outcome.EXCEPTION;
        }
    }

    /** Decode a (possibly mutated) public key, then verify the reference signature. */
    private static Outcome decodeVerify(Scheme s, String provider, byte[] pkBytes, byte[] sig) {
        try {
            PublicKey pk = KeyFactory.getInstance(s.keyFactoryName(), provider)
                    .generatePublic(new X509EncodedKeySpec(pkBytes));
            return verify(s, provider, pk, MESSAGE, sig);
        } catch (Exception e) {
            return Outcome.EXCEPTION;
        }
    }

    private static KeyPair keyPair(Scheme s, String provider) throws Exception {
        return KeyPairGenerator.getInstance(s.jcaName, provider).generateKeyPair();
    }

    private static byte[] sign(Scheme s, String provider, PrivateKey key, byte[] msg) throws Exception {
        Signature sig = Signature.getInstance(s.jcaName, provider);
        sig.initSign(key);
        sig.update(msg);
        return sig.sign();
    }

    private static Outcome verify(Scheme s, String provider, PublicKey key, byte[] msg, byte[] signature) {
        try {
            Signature sig = Signature.getInstance(s.jcaName, provider);
            sig.initVerify(key);
            sig.update(msg);
            return sig.verify(signature) ? Outcome.TRUE : Outcome.FALSE;
        } catch (Exception e) {
            return Outcome.EXCEPTION;
        }
    }

    private static String sigInterop(Scheme s, String verifyProv, PublicKey pk, byte[] sig) {
        try {
            PublicKey pkB = KeyFactory.getInstance(s.keyFactoryName(), verifyProv)
                    .generatePublic(new X509EncodedKeySpec(pk.getEncoded()));
            return verify(s, verifyProv, pkB, MESSAGE, sig) == Outcome.TRUE ? "MATCH" : "FAIL";
        } catch (Exception ex) {
            return "FAIL:" + ex.getClass().getSimpleName();
        }
    }

    private static boolean canDecodePublic(Scheme s, String provider, byte[] enc) {
        try {
            KeyFactory.getInstance(s.keyFactoryName(), provider)
                    .generatePublic(new X509EncodedKeySpec(enc));
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean canDecodePrivate(Scheme s, String provider, byte[] enc) {
        try {
            KeyFactory.getInstance(s.keyFactoryName(), provider)
                    .generatePrivate(new PKCS8EncodedKeySpec(enc));
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
