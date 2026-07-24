import java.security.*;
import java.security.spec.*;
import java.util.*;

/**
 * Three-way ML-DSA verify differential: BouncyCastle vs JDK (SUN) vs Amazon
 * Corretto Crypto Provider (ACCP, AWS-LC lineage). Same methodology as the
 * BC-vs-JDK study: one reference keypair + one valid signature per parameter
 * set, the public key re-imported natively (X.509 SPKI) into each provider,
 * then a battery of byte-identical signature mutations verified under all three.
 * Records TRUE / FALSE / EXCEPTION and flags any tcId where the three providers
 * do not agree on the accept/reject/throw class.
 */
public class MlDsaThreeWay {
    static final byte[] MSG = "differential-test-message".getBytes();

    public static void main(String[] args) throws Exception {
        Security.addProvider((Provider) Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider").getDeclaredConstructor().newInstance());
        Security.addProvider((Provider) Class.forName("com.amazon.corretto.crypto.provider.AmazonCorrettoCryptoProvider").getField("INSTANCE").get(null));
        String[] provs = {"BC", "SUN", "AmazonCorrettoCryptoProvider"};
        String[] labels = {"BC", "SUN", "ACCP"};

        int divergences = 0;
        for (String ps : new String[]{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
            // reference key + valid signature, generated with BC
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(ps, "BC");
            KeyPair kp = kpg.generateKeyPair();
            byte[] spki = kp.getPublic().getEncoded();
            Signature s = Signature.getInstance("ML-DSA", "BC");
            s.initSign(kp.getPrivate()); s.update(MSG);
            byte[] validSig = s.sign();

            // re-import the public key natively into each provider
            PublicKey[] pks = new PublicKey[3];
            for (int i = 0; i < 3; i++) {
                try { pks[i] = KeyFactory.getInstance("ML-DSA", provs[i]).generatePublic(new X509EncodedKeySpec(spki)); }
                catch (Exception e) { pks[i] = null; System.out.println("  ["+ps+"] pubkey import FAILED into "+labels[i]+": "+e.getMessage()); }
            }

            System.out.println("== " + ps + " ==");
            for (Object[] mut : mutations(validSig)) {
                String name = (String) mut[0]; byte[] sig = (byte[]) mut[1];
                String[] out = new String[3];
                for (int i = 0; i < 3; i++) out[i] = verify(pks[i], provs[i], sig);
                boolean agree = out[0].equals(out[1]) && out[1].equals(out[2]);
                // class-level agreement (TRUE/FALSE/EXC) — the #2367 concern
                boolean classAgree = cls(out[0]).equals(cls(out[1])) && cls(out[1]).equals(cls(out[2]));
                if (!classAgree) divergences++;
                System.out.printf("  %-14s BC=%-22s SUN=%-22s ACCP=%-22s%s%n",
                    name, out[0], out[1], out[2], classAgree ? "" : "   <<< DIVERGENCE");
            }
        }
        System.out.println("\nclass-level divergences: " + divergences);
    }

    static String cls(String o){ return o.startsWith("EXC")?"EXC":o; }

    static String verify(PublicKey pk, String prov, byte[] sig) {
        if (pk == null) return "NO-KEY";
        try {
            Signature v = Signature.getInstance("ML-DSA", prov);
            v.initVerify(pk); v.update(MSG);
            return v.verify(sig) ? "TRUE" : "FALSE";
        } catch (Exception e) {
            String m = e.getClass().getSimpleName();
            return "EXC:" + m;
        }
    }

    static List<Object[]> mutations(byte[] v) {
        List<Object[]> m = new ArrayList<>();
        m.add(new Object[]{"valid", v.clone()});
        m.add(new Object[]{"truncate-1", Arrays.copyOf(v, v.length - 1)});
        m.add(new Object[]{"truncate-half", Arrays.copyOf(v, v.length / 2)});
        byte[] ext1 = Arrays.copyOf(v, v.length + 1); m.add(new Object[]{"extend-1", ext1});
        byte[] extB = Arrays.copyOf(v, v.length + 32); m.add(new Object[]{"extend-block", extB});
        byte[] fl = v.clone(); fl[fl.length - 1] ^= 1; m.add(new Object[]{"flip-last-bit", fl});
        byte[] ff = v.clone(); ff[0] ^= 1; m.add(new Object[]{"flip-first-bit", ff});
        byte[] ones = new byte[v.length]; Arrays.fill(ones, (byte) 0xFF); m.add(new Object[]{"ones-all", ones});
        byte[] zero = new byte[v.length]; m.add(new Object[]{"zero-all", zero});
        m.add(new Object[]{"empty", new byte[0]});
        return m;
    }
}
