<?php
// The crypto assets of call forms that crypto.php does not have. Each want
// line states the asset of the call on its line.
namespace App\Security;

class Assets
{
    public function all(string $file, string $key): void
    {
        hash_hmac_file('md5', $file, $key); // want: HMAC ? mac hash=MD5
    }
}
