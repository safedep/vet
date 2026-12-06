using System.IdentityModel.Tokens.Jwt;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public class CryptoUse
{
    public void All(byte[] key, System.IO.Stream stream)
    {
        MD5.HashData(key); // want: MD5 ? hash
        using var sha1 = SHA1.Create(); // want: SHA-1 ? hash
        SHA256.HashData(key); // want: SHA-256 ? hash
        SHA512.HashData(key); // want: SHA-512 ? hash
        using var hmac = new HMACSHA256(key); // want: HMAC ? mac hash=SHA-256
        using var aes = Aes.Create(); // want: AES ? ?
        using var gcm = new AesGcm(key, 16); // want: AES ? ? mode=GCM
        using var tdes = TripleDES.Create(); // want: 3DES ? ?
        using var rsa = RSA.Create(2048); // want: RSA ? ?
        using var ecdsa = ECDsa.Create(); // want: ECDSA ? ?
        using var ecdh = ECDiffieHellman.Create(); // want: ECDH ? ?
        using var kdf = new Rfc2898DeriveBytes("p", key, 600000, HashAlgorithmName.SHA256);
        HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32);
        RandomNumberGenerator.GetBytes(32);
        var cert = new X509Certificate2(key);
        var tls = new SslStream(stream);
        var handler = new JwtSecurityTokenHandler();
        var hash = BCrypt.Net.BCrypt.HashPassword("p");
    }
}
