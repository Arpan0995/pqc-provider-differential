import java.security.*;
public class Probe {
  public static void main(String[] a) throws Exception {
    Provider p = (Provider) Class.forName("com.amazon.corretto.crypto.provider.AmazonCorrettoCryptoProvider").getField("INSTANCE").get(null);
    Security.addProvider(p);
    System.out.println("ACCP loaded: "+p.getName()+" v"+p.getVersionStr());
    for (Provider.Service s : p.getServices())
      if (s.getAlgorithm().toUpperCase().contains("DSA") && s.getAlgorithm().toUpperCase().contains("ML"))
        System.out.println("  "+s.getType()+"."+s.getAlgorithm());
  }
}
