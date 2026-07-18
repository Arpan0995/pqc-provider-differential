package org.pqcdiff;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.pqcdiff.core.Providers;
import org.pqcdiff.core.Scheme;
import org.pqcdiff.mutate.Mutators;

import javax.crypto.KEM;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class DifferentialInvariantsTest {

    @BeforeAll
    static void setUp() {
        Providers.install();
    }

    /** At least ML-KEM and ML-DSA must be differentially testable on this JVM. */
    @Test
    void hasTwoProvidersForCoreSchemes() {
        assertTrue(Scheme.ML_KEM_768.differential(), "ML-KEM-768 needs >=2 providers");
        assertTrue(Scheme.ML_DSA_65.differential(), "ML-DSA-65 needs >=2 providers");
    }

    /** Mutators are deterministic and byte-identical across calls (differential validity). */
    @Test
    void mutatorsAreDeterministic() {
        byte[] base = new byte[64];
        for (int i = 0; i < base.length; i++) {
            base[i] = (byte) i;
        }
        List<Mutators.Mutant> a = Mutators.all(base);
        List<Mutators.Mutant> b = Mutators.all(base);
        assertEquals(a.size(), b.size());
        for (int i = 0; i < a.size(); i++) {
            assertEquals(a.get(i).name(), b.get(i).name());
            assertTrue(java.util.Arrays.equals(a.get(i).bytes(), b.get(i).bytes()),
                    "mutation " + a.get(i).name() + " not deterministic");
        }
    }

    /** ML-DSA-65 signed by BC verifies under the JDK SUN provider (cross-provider interop). */
    @Test
    void mlDsaCrossProviderVerify() throws Exception {
        Scheme s = Scheme.ML_DSA_65;
        assumeTrue(s.providers().containsAll(List.of("SUN", "BC")), "need SUN and BC");
        KeyPair kp = KeyPairGenerator.getInstance(s.jcaName, "BC").generateKeyPair();
        byte[] msg = "x".getBytes(StandardCharsets.UTF_8);
        Signature sign = Signature.getInstance(s.jcaName, "BC");
        sign.initSign(kp.getPrivate());
        sign.update(msg);
        byte[] sig = sign.sign();

        PublicKey pkSun = KeyFactory.getInstance("ML-DSA", "SUN")
                .generatePublic(new X509EncodedKeySpec(kp.getPublic().getEncoded()));
        Signature verify = Signature.getInstance(s.jcaName, "SUN");
        verify.initVerify(pkSun);
        verify.update(msg);
        assertTrue(verify.verify(sig), "BC-signed ML-DSA did not verify under SUN");
    }

    /** ML-KEM-768 encapsulated by SunJCE decapsulates under BC to the same secret. */
    @Test
    void mlKemCrossProviderSecretMatch() throws Exception {
        Scheme s = Scheme.ML_KEM_768;
        assumeTrue(s.providers().containsAll(List.of("SunJCE", "BC")), "need SunJCE and BC");
        KeyPair kp = KeyPairGenerator.getInstance(s.jcaName, "BC").generateKeyPair();
        PublicKey ekSun = KeyFactory.getInstance("ML-KEM", "SunJCE")
                .generatePublic(new X509EncodedKeySpec(kp.getPublic().getEncoded()));

        KEM kemSun = KEM.getInstance("ML-KEM", "SunJCE");
        KEM.Encapsulated e = kemSun.newEncapsulator(ekSun, null, null).encapsulate();

        KEM kemBc = KEM.getInstance("ML-KEM", "BC");
        byte[] secretBc = kemBc.newDecapsulator(kp.getPrivate()).decapsulate(e.encapsulation()).getEncoded();
        assertTrue(java.util.Arrays.equals(e.key().getEncoded(), secretBc),
                "cross-provider ML-KEM secret mismatch");
    }

    /** FIPS 203 implicit rejection with each provider's OWN key: a same-length
     *  corrupted ciphertext must not throw and must yield a different secret. Both
     *  providers must conform (this is the corrected, own-key methodology). */
    @Test
    void mlKemImplicitRejectionBothProviders() throws Exception {
        Scheme s = Scheme.ML_KEM_768;
        for (String p : s.providers()) {
            KeyPair kp = KeyPairGenerator.getInstance(s.jcaName, p).generateKeyPair();
            KEM kem = KEM.getInstance("ML-KEM", p);
            KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic(), null, null).encapsulate();
            byte[] ct = e.encapsulation().clone();
            ct[5] ^= 0x01;   // same length, one bit flipped
            byte[] secret = kem.newDecapsulator(kp.getPrivate()).decapsulate(ct).getEncoded();
            assertTrue(secret.length > 0, p + ": implicit rejection should still return a secret");
            assertTrue(!java.util.Arrays.equals(secret, e.key().getEncoded()),
                    p + ": implicit-rejection secret should differ from the valid secret");
        }
    }

    /** Verified divergence (regression anchor): BC's ML-DSA private-key PKCS#8 does
     *  not import into the JDK SUN provider, while the JDK's imports into BC. */
    @Test
    void mlDsaPrivateKeyPortabilityIsAsymmetric() throws Exception {
        Scheme s = Scheme.ML_DSA_65;
        assumeTrue(s.providers().containsAll(List.of("SUN", "BC")), "need SUN and BC");
        byte[] bcPriv = KeyPairGenerator.getInstance(s.jcaName, "BC")
                .generateKeyPair().getPrivate().getEncoded();
        byte[] sunPriv = KeyPairGenerator.getInstance(s.jcaName, "SUN")
                .generateKeyPair().getPrivate().getEncoded();
        // SUN -> BC succeeds
        java.security.KeyFactory.getInstance("ML-DSA", "BC")
                .generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(sunPriv));
        // BC -> SUN fails
        boolean threw = false;
        try {
            java.security.KeyFactory.getInstance("ML-DSA", "SUN")
                    .generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(bcPriv));
        } catch (Exception e) {
            threw = true;
        }
        assertTrue(threw, "expected BC ML-DSA private key to fail import into SUN");
    }

    /** Verified divergence (regression anchor): on a truncated ML-DSA signature the
     *  JDK SUN provider throws while BouncyCastle returns false. */
    @Test
    void mlDsaVerifyPolicyDivergesOnTruncatedSignature() throws Exception {
        Scheme s = Scheme.ML_DSA_65;
        assumeTrue(s.providers().containsAll(List.of("SUN", "BC")), "need SUN and BC");
        byte[] msg = "m".getBytes(StandardCharsets.UTF_8);
        int sunThrew = 0;
        int bcFalse = 0;
        for (String p : List.of("SUN", "BC")) {
            KeyPair kp = KeyPairGenerator.getInstance(s.jcaName, p).generateKeyPair();
            Signature sign = Signature.getInstance(s.jcaName, p);
            sign.initSign(kp.getPrivate());
            sign.update(msg);
            byte[] sig = sign.sign();
            byte[] truncated = java.util.Arrays.copyOf(sig, sig.length - 1);
            Signature v = Signature.getInstance(s.jcaName, p);
            v.initVerify(kp.getPublic());
            v.update(msg);
            try {
                if (!v.verify(truncated) && p.equals("BC")) {
                    bcFalse++;
                }
            } catch (Exception e) {
                if (p.equals("SUN")) {
                    sunThrew++;
                }
            }
        }
        assertEquals(1, sunThrew, "SUN should throw on a truncated ML-DSA signature");
        assertEquals(1, bcFalse, "BC should return false on a truncated ML-DSA signature");
    }
}
