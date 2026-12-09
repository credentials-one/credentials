# frozen_string_literal: true

require 'base64'
require 'json'
require 'openssl'
require 'securerandom'

module CredentialsOne
  API_TOKEN_PREFIX = 'sf_pat_'
  API_TOKEN_LOCAL_KEY_PREFIX = 'sf_kek_'
  API_TOKEN_LOCAL_KEK_INFO = 'credentials-api-token-kek-v2'
  API_TOKEN_KEK_INFO = 'credentials-api-token-v1'

  GCM_IV_BYTES = 12
  GCM_TAG_BYTES = 16

  UnwrappedVaultKeys = Struct.new(:vault_key, :private_key, :public_key, keyword_init: true)

  module Crypto
    module_function

    def derive_kek(decryption_key, kdf_salt_b64, info = API_TOKEN_LOCAL_KEK_INFO)
      raise AuthenticationError, 'Local decryption key (sf_kek_...) is required' if decryption_key.to_s.empty?

      salt = Base64.strict_decode64(kdf_salt_b64.strip)
      OpenSSL::KDF.hkdf(
        decryption_key.encode('UTF-8'),
        salt: salt,
        info: (info.to_s.empty? ? API_TOKEN_LOCAL_KEK_INFO : info).encode('UTF-8'),
        length: 32,
        hash: 'SHA256'
      )
    end

    def open_gcm(ciphertext_b64, iv_b64, key)
      actual_ct = ciphertext_b64.to_s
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
      raise DecryptionError, 'Ciphertext too short for GCM tag' if raw.bytesize <= GCM_TAG_BYTES

      iv = Base64.strict_decode64(actual_iv)
      raise DecryptionError, 'Invalid AES-GCM IV length' unless iv.bytesize == GCM_IV_BYTES

      ct = raw.byteslice(0, raw.bytesize - GCM_TAG_BYTES)
      tag = raw.byteslice(raw.bytesize - GCM_TAG_BYTES, GCM_TAG_BYTES)

      cipher = OpenSSL::Cipher.new('aes-256-gcm')
      cipher.decrypt
      cipher.key = key
      cipher.iv = iv
      cipher.auth_tag = tag
      cipher.update(ct) + cipher.final
    rescue OpenSSL::Cipher::CipherError => e
      raise DecryptionError, "AES-256-GCM decryption failed: #{e.message}"
    end

    def seal_gcm(plaintext, key)
      iv = SecureRandom.random_bytes(GCM_IV_BYTES)
      cipher = OpenSSL::Cipher.new('aes-256-gcm')
      cipher.encrypt
      cipher.key = key
      cipher.iv = iv
      ct = cipher.update(plaintext) + cipher.final
      {
        'encryptedData' => Base64.strict_encode64(ct + cipher.auth_tag(GCM_TAG_BYTES)),
        'iv' => Base64.strict_encode64(iv)
      }
    end

    def b64url_to_bn(value)
      raw = Base64.urlsafe_decode64(value.strip)
      OpenSSL::BN.new(raw, 2)
    end

    def rsa_from_jwk(jwk)
      asn1 = OpenSSL::ASN1::Sequence.new([
        OpenSSL::ASN1::Integer.new(0),
        OpenSSL::ASN1::Integer.new(b64url_to_bn(jwk.fetch('n'))),
        OpenSSL::ASN1::Integer.new(b64url_to_bn(jwk.fetch('e'))),
        OpenSSL::ASN1::Integer.new(b64url_to_bn(jwk.fetch('d'))),
        OpenSSL::ASN1::Integer.new(b64url_to_bn(jwk.fetch('p'))),
        OpenSSL::ASN1::Integer.new(b64url_to_bn(jwk.fetch('q'))),
        OpenSSL::ASN1::Integer.new(b64url_to_bn(jwk.fetch('dp'))),
        OpenSSL::ASN1::Integer.new(b64url_to_bn(jwk.fetch('dq'))),
        OpenSSL::ASN1::Integer.new(b64url_to_bn(jwk.fetch('qi')))
      ])
      OpenSSL::PKey::RSA.new(asn1.to_der)
    end

    def unwrap_vault_keys(decryption_key, keys)
      version = (keys['keyVersion'] || 2).to_i
      info = keys['info'] || (version < 2 ? API_TOKEN_KEK_INFO : API_TOKEN_LOCAL_KEK_INFO)
      kek = derive_kek(decryption_key, keys.fetch('kdfSalt'), info)

      w_vault = JSON.parse(keys.fetch('wrappedVaultKey'))
      vault_key = open_gcm(w_vault.fetch('ciphertext'), w_vault.fetch('iv'), kek)

      w_priv = JSON.parse(keys.fetch('wrappedPrivateKey'))
      priv_jwk = JSON.parse(open_gcm(w_priv.fetch('ciphertext'), w_priv.fetch('iv'), kek).force_encoding('UTF-8'))
      priv_key = rsa_from_jwk(priv_jwk)
      UnwrappedVaultKeys.new(vault_key: vault_key, private_key: priv_key, public_key: priv_key.public_key)
    end

    def resolve_item_key(encrypted_account_key, vault)
      if encrypted_account_key && !encrypted_account_key.empty?
        raw = Base64.strict_decode64(encrypted_account_key)
        return vault.private_key.decrypt(raw, {
          'rsa_padding_mode' => 'oaep',
          'rsa_oaep_md' => 'sha256',
          'rsa_mgf1_md' => 'sha256'
        })
      end
      vault.vault_key
    end

    def decrypt_item_payload(encrypted_data, iv, encrypted_account_key, vault)
      item_key = resolve_item_key(encrypted_account_key, vault)
      plain = open_gcm(encrypted_data, iv, item_key).force_encoding('UTF-8')
      JSON.parse(plain)
    end

    def encrypt_new_item_payload(payload, vault)
      item_key = SecureRandom.random_bytes(32)
      sealed = seal_gcm(JSON.generate(payload).encode('UTF-8'), item_key)
      wrapped = vault.public_key.encrypt(item_key, {
        'rsa_padding_mode' => 'oaep',
        'rsa_oaep_md' => 'sha256',
        'rsa_mgf1_md' => 'sha256'
      })
      sealed.merge('encryptedAccountKey' => Base64.strict_encode64(wrapped))
    end
  end
end
