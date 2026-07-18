package org.pqcdiff.kem;

import org.pqcdiff.core.Csv;
import org.pqcdiff.core.Providers;
import org.pqcdiff.core.Scheme;
import org.pqcdiff.mutate.Mutators;

import javax.crypto.KEM;
import javax.crypto.SecretKey;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;

/**
 * ML-KEM (FIPS 203) differential tests.
 *
 * Portability (E1): for every ordered provider pair (A,B), can B decode A's
 * public and private key encodings, and does a cross-provider encapsulate/
 * decapsulate agree on the shared secret? Key portability is tested separately
 * for public and private keys, in each direction, so an asymmetric failure is
 * attributed precisely.
 *
 * Rejection (E2): each provider generates its OWN key, encapsulates its own
 * valid ciphertext, and decapsulates a mutated copy. Using each provider's own
 * key is essential: feeding one provider's key object to another provider's
 * decapsulator conflates key-interoperability with the decoder's rejection
 * policy. FIPS 203 mandates implicit rejection -- a same-length invalid
 * ciphertext must yield a pseudorandom secret, not an error -- so the observable
 * is {ACCEPT (secret == valid), IMPLICIT-REJECT (secret != valid), EXCEPTION},
 * and we compare that policy across providers.
 */
public final class KemDifferential {

    private KemDifferential() {}

    public static void run(Path resultsDir) throws Exception {
        Providers.install();
        List<String> portability = new ArrayList<>();
        List<String> rejection = new ArrayList<>();

        for (Scheme s : Scheme.values()) {
            if (s.kind != Scheme.Kind.KEM) {
                continue;
            }
            List<String> provs = s.providers();
            System.out.printf("%n== %s  providers=%s ==%n", s.jcaName, provs);

            // ---- E1 portability across ordered provider pairs ----
            for (String a : provs) {
                KeyPair kp = keyPair(s, a);
                int privLen = kp.getPrivate().getEncoded().length;
                int pubLen = kp.getPublic().getEncoded().length;
                for (String b : provs) {
                    String pub = canDecodePublic(s, b, kp.getPublic().getEncoded()) ? "OK" : "FAIL";
                    String priv = canDecodePrivate(s, b, kp.getPrivate().getEncoded()) ? "OK" : "FAIL";
                    String func = kemInterop(s, a, b, kp);
                    portability.add(String.join(",", s.jcaName, a, b,
                            String.valueOf(pubLen), String.valueOf(privLen), pub, priv, func));
                    System.out.printf("  %-6s->%-6s  pubkey=%-4s privkey=%-4s kem=%s%n",
                            a, b, pub, priv, func);
                }
            }

            // ---- E2 own-key rejection policy (multi-trial) ----
            // KEM decaps needs the private key, which does NOT interoperate across
            // providers (see E1), so a byte-identical differential is impossible;
            // each provider must use its own key. To separate the decoder's throw
            // policy from ML-KEM's inherent (probabilistic) single-bit ciphertext
            // malleability, each mutation is run over TRIALS keys and we report the
            // throw rate. The differential compares whether providers ever throw.
            for (String mutName : mutationNamesForCt(s, provs.get(0))) {
                List<String> policies = new ArrayList<>();
                for (String p : provs) {
                    policies.add(ownKeyDecapPolicy(s, p, mutName));
                }
                boolean agree = policies.stream().map(KemDifferential::policyClass)
                        .distinct().count() == 1;
                rejection.add(String.join(",", s.jcaName, "ciphertext", mutName,
                        String.join("|", provs), String.join("|", policies), String.valueOf(agree)));
                if (!agree) {
                    System.out.printf("  DIVERGENCE ct/%s: %s -> %s%n", mutName, provs, policies);
                }
            }
        }

        Csv.write(resultsDir.resolve("kem-portability.csv"),
                "scheme,from,to,pub_len,priv_len,pubkey_import,privkey_import,kem_interop", portability);
        Csv.write(resultsDir.resolve("kem-rejection.csv"),
                "scheme,target,mutation,providers,outcomes,agree", rejection);
    }

    private static final int TRIALS = 8;

    /**
     * Runs the named mutation over TRIALS fresh keys and reports the provider's
     * policy: EXCEPTION(k/N) if it throws on k of N trials, else IMPLICIT-REJECT
     * (with an ACCEPT tally when a mutated ciphertext reproduces the valid secret,
     * an inherent ML-KEM property rather than a provider divergence).
     */
    private static String ownKeyDecapPolicy(Scheme s, String provider, String mutationName) {
        int threw = 0;
        int accepted = 0;
        for (int i = 0; i < TRIALS; i++) {
            try {
                KeyPair kp = keyPair(s, provider);
                KEM kem = KEM.getInstance(s.keyFactoryName(), provider);
                KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic(), null, null).encapsulate();
                byte[] validSecret = e.key().getEncoded();
                byte[] mutant = mutationByName(e.encapsulation(), mutationName);
                SecretKey k = kem.newDecapsulator(kp.getPrivate()).decapsulate(mutant);
                if (java.util.Arrays.equals(k.getEncoded(), validSecret)) {
                    accepted++;
                }
            } catch (Exception ex) {
                threw++;
            }
        }
        if (threw == TRIALS) {
            return "EXCEPTION";
        }
        if (threw > 0) {
            return "EXCEPTION(" + threw + "/" + TRIALS + ")";
        }
        return accepted > 0 ? "IMPLICIT-REJECT(+" + accepted + "acc)" : "IMPLICIT-REJECT";
    }

    /** Collapses a policy string to its class: throws (any rate) vs implicit-reject. */
    private static String policyClass(String policy) {
        return policy.startsWith("EXCEPTION") ? "THROWS" : "IMPLICIT-REJECT";
    }

    private static byte[] mutationByName(byte[] valid, String name) {
        for (Mutators.Mutant m : Mutators.all(valid)) {
            if (m.name().equals(name)) {
                return m.bytes();
            }
        }
        throw new IllegalArgumentException(name);
    }

    private static List<String> mutationNamesForCt(Scheme s, String provider) throws Exception {
        KeyPair kp = keyPair(s, provider);
        KEM kem = KEM.getInstance(s.keyFactoryName(), provider);
        byte[] ct = kem.newEncapsulator(kp.getPublic(), null, null).encapsulate().encapsulation();
        return Mutators.all(ct).stream().map(Mutators.Mutant::name).toList();
    }

    private static KeyPair keyPair(Scheme s, String provider) throws Exception {
        return KeyPairGenerator.getInstance(s.jcaName, provider).generateKeyPair();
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

    /** A keygen, B encapsulates against A's re-imported public key, A decapsulates. */
    private static String kemInterop(Scheme s, String keygen, String encaps, KeyPair kp) {
        try {
            PublicKey ekB = KeyFactory.getInstance(s.keyFactoryName(), encaps)
                    .generatePublic(new X509EncodedKeySpec(kp.getPublic().getEncoded()));
            KEM.Encapsulated e = KEM.getInstance(s.keyFactoryName(), encaps)
                    .newEncapsulator(ekB, null, null).encapsulate();
            byte[] secretA = KEM.getInstance(s.keyFactoryName(), keygen)
                    .newDecapsulator(kp.getPrivate()).decapsulate(e.encapsulation()).getEncoded();
            return java.util.Arrays.equals(secretA, e.key().getEncoded()) ? "MATCH" : "MISMATCH";
        } catch (Exception ex) {
            return "FAIL:" + ex.getClass().getSimpleName();
        }
    }
}
