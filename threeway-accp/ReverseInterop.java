import java.security.*;
import java.security.spec.*;
public class ReverseInterop {
  public static void main(String[] a) throws Exception {
    Security.addProvider((Provider)Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider").getDeclaredConstructor().newInstance());
    Security.addProvider((Provider)Class.forName("com.amazon.corretto.crypto.provider.AmazonCorrettoCryptoProvider").getField("INSTANCE").get(null));
    byte[] msg="reverse".getBytes();
    // ACCP generates + signs; BC verifies
    KeyPair kp=KeyPairGenerator.getInstance("ML-DSA-65","AmazonCorrettoCryptoProvider").generateKeyPair();
    Signature s=Signature.getInstance("ML-DSA","AmazonCorrettoCryptoProvider"); s.initSign(kp.getPrivate()); s.update(msg);
    byte[] sig=s.sign();
    byte[] spki=kp.getPublic().getEncoded();
    PublicKey bcPk=KeyFactory.getInstance("ML-DSA","BC").generatePublic(new X509EncodedKeySpec(spki));
    Signature v=Signature.getInstance("ML-DSA","BC"); v.initVerify(bcPk); v.update(msg);
    System.out.println("ACCP-generated key+sig, verified by BC: "+v.verify(sig));
  }
}
