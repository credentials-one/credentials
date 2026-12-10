# frozen_string_literal: true

Gem::Specification.new do |spec|
  spec.name = 'credentials-one'
  spec.version = '1.0.4'
  spec.authors = ['Credentials.one']
  spec.email = ['packages@credentials.one']
  spec.summary = 'Official zero-knowledge Ruby SDK for Credentials.one (/api/v1)'
  spec.description = 'Zero-knowledge client for Credentials.one vault supporting local HKDF/AES-GCM/RSA-OAEP decryption and server-mode API tokens.'
  spec.homepage = 'https://credentials.one'
  spec.license = 'Apache-2.0'
  spec.required_ruby_version = '>= 3.0'
  spec.add_runtime_dependency 'base64', '~> 0.2'
  spec.files = Dir['lib/**/*.rb', 'README.md', 'LICENSE']
  spec.require_paths = ['lib']
  spec.metadata = {
    'source_code_uri' => 'https://github.com/credentials-one/credentials',
    'homepage_uri' => 'https://credentials.one'
  }
end
