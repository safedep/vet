// The crypto assets of call forms that Crypto.java does not have. Each want
// line states the asset of the call on its line.
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import org.bouncycastle.crypto.digests.Blake2bDigest;
import org.bouncycastle.crypto.digests.Blake3Digest;

class Assets {
  void all(byte[] key) throws Exception {
    MessageDigest.getInstance("SHA-384"); // want: SHA-384 ? hash
    MessageDigest.getInstance("SHA3-512"); // want: SHA3-512 ? hash
    new Blake2bDigest(); // want: BLAKE2b ? hash
    new Blake3Digest(); // want: BLAKE3 ? hash
    Mac.getInstance("HmacSHA1"); // want: HMAC ? mac
    Cipher.getInstance("AES"); // want: AES ? ?
    Cipher.getInstance("RC4"); // want: RC4 ? ?
    Cipher.getInstance("Blowfish/CBC/PKCS5Padding"); // want: Blowfish ? ?
    Cipher.getInstance("ChaCha20"); // want: ChaCha20 ? ?
    Cipher.getInstance("ChaCha20-Poly1305"); // want: ChaCha20-Poly1305 ? ?
    KeyPairGenerator.getInstance("DSA"); // want: DSA ? keygen
    KeyPairGenerator.getInstance("ECDSA"); // want: ECDSA ? keygen
    Signature.getInstance("SHA1withRSA"); // want: RSA ? ?
    Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // want: RSA ? ?
  }
}
