// The crypto assets of call forms that Crypto.cs does not have. Each want
// line states the asset of the call on its line.
using System.Security.Cryptography;

class Assets
{
    void All(byte[] key)
    {
        using var hmac = new HMACMD5(key); // want: HMAC ? mac hash=MD5
        using var fq = new System.Security.Cryptography.HMACMD5(key); // want: HMAC ? mac hash=MD5
        using var sha3 = SHA3_384.HashData(key); // want: SHA3-384 ? hash
    }
}
