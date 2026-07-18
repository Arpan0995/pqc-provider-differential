package org.pqcdiff.core;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Provider;
import java.security.Security;

/** Provider registration and identification. */
public final class Providers {

    public static final String BC = "BC";

    private Providers() {}

    public static void install() {
        if (Security.getProvider(BC) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    /** All installed provider names, JDK built-ins first, BC last, for stable output. */
    public static String[] all() {
        install();
        Provider[] ps = Security.getProviders();
        String[] names = new String[ps.length];
        for (int i = 0; i < ps.length; i++) {
            names[i] = ps[i].getName();
        }
        return names;
    }
}
