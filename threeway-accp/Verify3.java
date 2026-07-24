import java.security.*;
import java.security.spec.*;
import java.util.*;
/** Deep provenance check: prove each verify is serviced by the intended provider,
 *  the re-imported key belongs to that provider, and there is no silent fallback. */
public class Verify3 {
  static final byte[] MSG="prov-check".getBytes();
  public static void main(String[] a) throws Exception {
    Security.addProvider((Provider)Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider").getDeclaredConstructor().newInstance());
    Security.addProvider((Provider)Class.forName("com.amazon.corretto.crypto.provider.AmazonCorrettoCryptoProvider").getField("INSTANCE").get(null));
    String[] provs={"BC","SUN","AmazonCorrettoCryptoProvider"};
    KeyPair kp=KeyPairGenerator.getInstance("ML-DSA-65","BC").generateKeyPair();
    Signature s=Signature.getInstance("ML-DSA","BC"); s.initSign(kp.getPrivate()); s.update(MSG);
    byte[] sig=s.sign();
    byte[] spki=kp.getPublic().getEncoded();
    byte[] trunc=Arrays.copyOf(sig,sig.length-1);
    for(String p:provs){
      KeyFactory kf=KeyFactory.getInstance("ML-DSA",p);
      PublicKey pk=kf.generatePublic(new X509EncodedKeySpec(spki));
      Signature v=Signature.getInstance("ML-DSA",p);
      // PROVE which provider actually services this Signature + the key's provider + class
      System.out.println("provider requested="+p);
      System.out.println("   Signature serviced by = "+v.getProvider().getName());
      System.out.println("   KeyFactory serviced by = "+kf.getProvider().getName());
      System.out.println("   pubkey class = "+pk.getClass().getName());
      v.initVerify(pk); v.update(MSG);
      System.out.println("   valid sig verify   = "+v.verify(sig));
      Signature v2=Signature.getInstance("ML-DSA",p); v2.initVerify(pk); v2.update(MSG);
      String r; try{ r=String.valueOf(v2.verify(trunc)); }catch(Exception e){ r="THREW "+e.getClass().getSimpleName(); }
      System.out.println("   truncated verify   = "+r);
    }
  }
}
