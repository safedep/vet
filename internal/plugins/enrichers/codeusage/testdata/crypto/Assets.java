// The crypto assets of call forms that Crypto.java does not have. Each want
// line states the asset of the call on its line.
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.digests.Blake2bDigest;
import org.bouncycastle.crypto.digests.Blake3Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.macs.HMac;

class Assets {
  void all(byte[] key) throws Exception {
    MessageDigest.getInstance("SHA-384"); // want: SHA-384 ? hash
    MessageDigest.getInstance("SHA3-512"); // want: SHA3-512 ? hash
    new Blake2bDigest(); // want: BLAKE2b ? hash
    new Blake3Digest(); // want: BLAKE3 ? hash
    new SHA1Digest(); // want: SHA-1 ? hash
    new HMac(new SHA1Digest()); // want: HMAC ? mac hash=SHA-1
    Mac.getInstance("HmacSHA1"); // want: HMAC ? mac hash=SHA-1
    Cipher.getInstance("AES"); // want: AES ? ? mode=ECB padding=PKCS5
    Cipher.getInstance("RC4"); // want: RC4 ? ?
    Cipher.getInstance("Blowfish/CBC/PKCS5Padding"); // want: Blowfish ? ? mode=CBC padding=PKCS5
    Cipher.getInstance("ChaCha20"); // want: ChaCha20 ? ?
    Cipher.getInstance("ChaCha20-Poly1305"); // want: ChaCha20-Poly1305 ? ?
    KeyPairGenerator.getInstance("DSA"); // want: DSA ? keygen
    KeyPairGenerator.getInstance("ECDSA"); // want: ECDSA ? keygen
    Signature.getInstance("SHA1withRSA"); // want: RSA ? ? hash=SHA-1
    Signature.getInstance("MD5withRSA"); // want: RSA ? ? hash=MD5
    Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // want: RSA ? ? padding=OAEP
  }

  void byName(String alg, byte[] k) throws Exception {
    MessageDigest.getInstance(alg); // want: ? ? hash
    Cipher.getInstance(alg); // want: ? ? ?
    Cipher.getInstance("SM4/CBC/PKCS5Padding"); // want: ? ? ?
    Signature.getInstance(alg); // want: ? ? ?
    Mac.getInstance(alg); // want: ? ? mac
    KeyPairGenerator.getInstance(alg); // want: ? ? keygen
    KeyGenerator.getInstance(alg); // want: ? ? keygen
    KeyAgreement.getInstance(alg); // want: ? ? key-agree
    new SecretKeySpec(k, "AES"); // want: AES ? ?
  }

  void severalNames(byte[] k, boolean legacy) throws Exception {
    String alg = "DES";
    if (legacy) {
      alg = "DESede";
    } else {
      alg = "AES";
    }
    new SecretKeySpec(k, alg); // want: ? ? ?
    String pair = "RSA";
    if (legacy) {
      pair = "DSA";
    }
    KeyPairGenerator.getInstance(pair); // want: ? ? keygen
  }
}
