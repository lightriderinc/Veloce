import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;

class Crypto {
    void run() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        Signature sig = Signature.getInstance("SHA256withECDSA");
        Cipher legacy = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        MessageDigest sha = MessageDigest.getInstance("SHA-1");
        KeyAgreement agree = KeyAgreement.getInstance("ECDH");
    }
}
