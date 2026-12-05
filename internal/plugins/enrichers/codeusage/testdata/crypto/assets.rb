# The crypto assets of call forms that crypto.rb does not have. Each want
# line states the assets of the call on its line.
require 'openssl'

class Assets
  def hmac(key, data)
    OpenSSL::HMAC.hexdigest(OpenSSL::Digest.new('SHA1'), key, data)  # want: HMAC ? mac hash=SHA-1
    OpenSSL::Digest.new('SHA1')  # want: SHA-1 ? hash
  end
end
