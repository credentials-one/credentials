# frozen_string_literal: true

begin
  require 'puppet_x/credentials_one/client'
rescue LoadError
  require_relative '../../../puppet_x/credentials_one/client'
end

# Fetches a secret from Credentials.one zero-knowledge vault and wraps it in Puppet Sensitive[String]
# so plaintext never appears in Puppet reports or catalogs when called via Deferred().
Puppet::Functions.create_function(:'credentials_one::secret') do
  dispatch :secret do
    param 'String', :item_ref
    optional_param 'String', :field
    optional_param 'Hash', :options
    return_type 'Sensitive[String]'
  end

  def secret(item_ref, field = 'password', options = {})
    base_url = options['base_url'] || ENV['CREDENTIALS_URL'] || ENV['CREDENTIALS_BASE_URL'] || 'https://credentials.one'
    token = options['token'] || ENV['CREDENTIALS_TOKEN']
    dek = options['decryption_key'] || ENV['CREDENTIALS_KEY']

    client = PuppetX::CredentialsOne::Client.new(
      base_url: base_url,
      token: token,
      decryption_key: dek
    )
    value = client.get_secret(item_ref, field)
    Puppet::Pops::Types::PSensitiveType::Sensitive.new(value.to_s)
  end
end
