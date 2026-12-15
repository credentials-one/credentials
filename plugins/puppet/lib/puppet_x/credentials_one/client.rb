# frozen_string_literal: true

require 'base64'
require 'json'
require 'net/http'
require 'openssl'
require 'uri'

module PuppetX
  module CredentialsOne
    # Pure-stdlib zero-knowledge /api/v1 client for Puppet Deferred functions and Tasks.
    class Client
      UUID_RE = /\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/i
      LOCAL_KEK_INFO = 'credentials-api-token-kek-v2'
      SERVER_KEK_INFO = 'credentials-api-token-v1'

      def initialize(token:, base_url: 'https://credentials.one', decryption_key: nil, request_secret: nil, client_id: nil, client_secret: nil)
        raise ArgumentError, 'API token (sf_pat_...) is required' if token.to_s.strip.empty?
        raise ArgumentError, 'Refusing to send sf_kek_... as bearer token' if token.start_with?('sf_kek_')
        raise ArgumentError, 'API token must start with sf_pat_' unless token.start_with?('sf_pat_')

        trimmed = (base_url.to_s.strip.empty? ? 'https://credentials.one' : base_url.to_s.strip).sub(%r{/+$}, '')

        @api_root = trimmed.end_with?('/api/v1') ? trimmed : (trimmed.end_with?('/api') ? "#{trimmed}/v1" : "#{trimmed}/api/v1")
        @token = token.strip
        @dek = decryption_key.to_s.strip
        @dek = nil if @dek.empty?
        @request_secret = (request_secret || ENV['CREDENTIALS_REQUEST_SECRET']).to_s.strip
        @request_secret = nil if @request_secret.empty?
        @client_id = (client_id || ENV['CREDENTIALS_CLIENT_ID']).to_s.strip
        @client_id = nil if @client_id.empty?
        @client_secret = (client_secret || ENV['CREDENTIALS_CLIENT_SECRET']).to_s.strip
        @client_secret = nil if @client_secret.empty?
        @vault = nil
      end

      def get_secret(item_ref, field = 'password')
        item = resolve(item_ref)
        data = item['data'] || {}
        return data if field == 'all'
        return data[field] if data.key?(field)
        return fetch_password(item['id']) if field == 'password'

        nil
      end

      def resolve(item_ref)
        if UUID_RE.match?(item_ref)
          row = request(:get, "/items/#{URI.encode_www_form_component(item_ref)}")
          return { 'id' => item_ref, 'data' => decrypt_row(row, row['keys']) }
        end

        cursor = nil
        loop do
          qs = cursor ? "?limit=200&cursor=#{URI.encode_www_form_component(cursor)}" : '?limit=200'
          res = request(:get, "/items#{qs}")
          keys = res['keys']
          (res['items'] || []).each do |row|
            data = decrypt_row(row, keys)
            return { 'id' => row['id'], 'data' => data } if data['title'] == item_ref
          end
          cursor = res['nextCursor']
          break if cursor.nil? || cursor.empty?
        end
        raise Puppet::Error, "Credentials.one item not found: #{item_ref}"
      end

      private

      def fetch_password(id)
        row = request(:get, "/items/#{URI.encode_www_form_component(id)}/password")
        return row['password'] if row.key?('password')

        decrypt_row(row, row['keys'])['password']
      end

      def decrypt_row(row, keys)
        return row['data'] || {} unless row['encryptedData'] && @dek

        vault_key, priv_key = ensure_vault(row['keys'] || keys)
        ek = row['encryptedAccountKey']
        item_key = if ek && !ek.empty?
                     priv_key.decrypt(Base64.strict_decode64(ek), { 'rsa_padding_mode' => 'oaep', 'rsa_oaep_md' => 'sha256', 'rsa_mgf1_md' => 'sha256' })
                   else
                     vault_key
                   end
        JSON.parse(open_gcm(row['encryptedData'], row['iv'], item_key).force_encoding('UTF-8'))
      end

      def ensure_vault(keys)
        return @vault if @vault

        info = keys['info'] || ((keys['keyVersion'] || 2).to_i < 2 ? SERVER_KEK_INFO : LOCAL_KEK_INFO)
        kek = OpenSSL::KDF.hkdf(@dek.encode('UTF-8'), salt: Base64.strict_decode64(keys['kdfSalt']), info: info.encode('UTF-8'), length: 32, hash: 'SHA256')
        wv = JSON.parse(keys['wrappedVaultKey'])
        vault_key = open_gcm(wv['ciphertext'], wv['iv'], kek)
        wp = JSON.parse(keys['wrappedPrivateKey'])
        jwk = JSON.parse(open_gcm(wp['ciphertext'], wp['iv'], kek).force_encoding('UTF-8'))
        asn1 = OpenSSL::ASN1::Sequence.new(%w[n e d p q dp dq qi].each_with_object([OpenSSL::ASN1::Integer.new(0)]) do |k, arr|
          arr << OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(Base64.urlsafe_decode64(jwk.fetch(k)), 2))
        end)
        @vault = [vault_key, OpenSSL::PKey::RSA.new(asn1.to_der)]
      end

      def open_gcm(ct_b64, iv_b64, key)
        actual_ct = ct_b64.to_s
        actual_iv = iv_b64.to_s
        if actual_ct.start_with?('{"')
          begin
            legacy = JSON.parse(actual_ct)
            if legacy.is_a?(Hash) && legacy['ciphertext']
              actual_ct = legacy['ciphertext']
              actual_iv = legacy['iv'] if actual_iv.empty? && legacy['iv']
            end
          rescue JSON::ParserError
            # ignore
          end
        end

        raw = Base64.strict_decode64(actual_ct)
        iv = Base64.strict_decode64(actual_iv)
        cipher = OpenSSL::Cipher.new('aes-256-gcm')
        cipher.decrypt
        cipher.key = key
        cipher.iv = iv
        cipher.auth_tag = raw.byteslice(raw.bytesize - 16, 16)
        cipher.update(raw.byteslice(0, raw.bytesize - 16)) + cipher.final
      end

      def request(method, path)
        uri = URI.parse("#{@api_root}#{path}")
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == 'https'
        req = Net::HTTP::Get.new(uri.request_uri)
        req['Authorization'] = "Bearer #{@token}"
        req['Accept'] = 'application/json'
        req['X-Credentials-Tool'] = 'puppet'
        req['X-Credentials-Secret'] = @request_secret if @request_secret
        if @client_id && @client_secret
          req['X-Client-Id'] = @client_id
          req['X-Client-Secret'] = @client_secret
        end
        resp = http.request(req)
        raise "Credentials.one API HTTP #{resp.code}: #{resp.body}" unless resp.code.to_i.between?(200, 299)

        JSON.parse(resp.body)
      end
    end
  end
end
