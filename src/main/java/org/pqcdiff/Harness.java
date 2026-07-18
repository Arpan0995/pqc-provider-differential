package org.pqcdiff;

import org.pqcdiff.core.Providers;
import org.pqcdiff.core.Scheme;
import org.pqcdiff.kem.KemDifferential;
import org.pqcdiff.sig.SigDifferential;

import java.nio.file.Path;

/** Entry point: runs the KEM and signature differential experiments. */
public final class Harness {

    private Harness() {}

    public static void main(String[] args) throws Exception {
        Providers.install();
        printLandscape();
        String cmd = args.length > 0 ? args[0] : "all";
        Path results = Path.of(args.length > 1 ? args[1] : "results");
        switch (cmd) {
            case "kem" -> KemDifferential.run(results);
            case "sig" -> SigDifferential.run(results);
            case "all" -> {
                KemDifferential.run(results);
                SigDifferential.run(results);
            }
            default -> {
                System.err.println("usage: Harness [kem|sig|all] [resultsDir]");
                System.exit(2);
            }
        }
    }

    private static void printLandscape() {
        System.out.println("provider landscape (FIPS 203/204/205):");
        for (Scheme s : Scheme.values()) {
            var provs = s.providers();
            System.out.printf("  %-20s %s%s%n", s.jcaName, provs,
                    provs.size() >= 2 ? "  [differential]" : "  [single-provider]");
        }
    }
}
