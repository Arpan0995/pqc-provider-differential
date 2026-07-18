package org.pqcdiff.core;

import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;

/**
 * The FIPS 203/204/205 schemes under differential test, with runtime discovery
 * of which installed providers implement each. A scheme is "differentially
 * testable" when at least two independent providers offer it; single-provider
 * schemes (e.g. SLH-DSA on a JDK without it) fall back to self-consistency.
 */
public enum Scheme {

    ML_KEM_512("ML-KEM-512", Kind.KEM),
    ML_KEM_768("ML-KEM-768", Kind.KEM),
    ML_KEM_1024("ML-KEM-1024", Kind.KEM),

    ML_DSA_44("ML-DSA-44", Kind.SIG),
    ML_DSA_65("ML-DSA-65", Kind.SIG),
    ML_DSA_87("ML-DSA-87", Kind.SIG),

    SLH_DSA_128S("SLH-DSA-SHA2-128S", Kind.SIG),
    SLH_DSA_128F("SLH-DSA-SHA2-128F", Kind.SIG);

    public enum Kind { KEM, SIG }

    public final String jcaName;
    public final Kind kind;

    Scheme(String jcaName, Kind kind) {
        this.jcaName = jcaName;
        this.kind = kind;
    }

    /** Family name used by the JCA KeyFactory (parameter-set names are the KPG names). */
    public String keyFactoryName() {
        return switch (kind) {
            case KEM -> "ML-KEM";
            case SIG -> jcaName.startsWith("ML-DSA") ? "ML-DSA" : "SLH-DSA";
        };
    }

    /** Providers that offer a KeyPairGenerator for this scheme, in installation order. */
    public List<String> providers() {
        Providers.install();
        List<String> found = new ArrayList<>();
        for (Provider p : Security.getProviders()) {
            try {
                KeyPairGenerator.getInstance(jcaName, p.getName());
                found.add(p.getName());
            } catch (Exception ignored) {
                // provider does not offer this scheme
            }
        }
        return found;
    }

    public boolean differential() {
        return providers().size() >= 2;
    }

    public KeyFactory keyFactory(String provider) throws Exception {
        return KeyFactory.getInstance(keyFactoryName(), provider);
    }
}
