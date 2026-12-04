import java.security.MessageDigest;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import org.mindrot.jbcrypt.BCrypt;
import io.jsonwebtoken.Jwts;

class Crypto {
  void all(byte[] key) throws Exception {
    MessageDigest.getInstance("MD5"); // want: MD5 ? hash
    MessageDigest.getInstance("SHA-1"); // want: SHA-1 ? hash
    MessageDigest.getInstance("SHA-256"); // want: SHA-256 ? hash
    MessageDigest.getInstance("SHA-512"); // want: SHA-512 ? hash
    Mac.getInstance("HmacSHA256"); // want: HMAC ? mac hash=SHA-256
    Cipher.getInstance("AES/GCM/NoPadding"); // want: AES ? ? mode=GCM padding=None
    Cipher.getInstance("DESede/CBC/PKCS5Padding"); // want: 3DES ? ? mode=CBC padding=PKCS5
    new SecretKeySpec(key, "DES"); // want: DES ? ?
    KeyPairGenerator.getInstance("RSA"); // want: RSA ? keygen
    KeyPairGenerator.getInstance("EC"); // want: EC ? keygen
    Signature.getInstance("Ed25519"); // want: Ed25519 ? ?
    KeyAgreement.getInstance("ECDH"); // want: ECDH ? key-agree
    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    BCrypt.hashpw("p", BCrypt.gensalt());
    new SecureRandom();
    SSLContext.getInstance("TLSv1.3");
    CertificateFactory.getInstance("X.509");
    Jwts.builder();
  }
}
