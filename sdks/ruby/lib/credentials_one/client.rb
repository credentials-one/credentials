# frozen_string_literal: true

require 'json'
require 'net/http'
require 'uri'

module CredentialsOne
  class Error < StandardError
    attr_reader :status_code

    def initialize(message, status_code = 0)
      super(message)
      @status_code = status_code
    end
  end

  class AuthenticationError < Error; end
  class ForbiddenError < Error; end
  class NotFoundError < Error; end
  class ValidationError < Error; end
  class DecryptionError < Error; end
  class RateLimitError < Error; end

  class Client
    UUID_RE = /\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/i

    attr_reader :api_root

    def initialize(token:, base_url: 'https://credentials.one', decryption_key: nil, timeout: 30, tool: 'sdk-ruby', request_secret: nil, client_id: nil, client_secret: nil)
      clean_token = token.to_s.strip
      raise AuthenticationError.new('API token (sf_pat_...) is required', 401) if clean_token.empty?
      if clean_token.start_with?(API_TOKEN_LOCAL_KEY_PREFIX)
        raise AuthenticationError.new('Refusing to send sf_kek_... as bearer token', 401)
      end
      unless clean_token.start_with?(API_TOKEN_PREFIX)
        raise AuthenticationError.new("API token must start with #{API_TOKEN_PREFIX}", 401)
      end

      clean_key = decryption_key.to_s.strip
      clean_key = nil if clean_key.empty?
      if clean_key && !clean_key.start_with?(API_TOKEN_LOCAL_KEY_PREFIX)
        raise ValidationError.new("decryption_key must start with #{API_TOKEN_LOCAL_KEY_PREFIX}", 400)
      end

      @api_root = normalize_api_root(base_url)
      @token = clean_token
      @decryption_key = clean_key
      @timeout = timeout
      @tool = tool.to_s.strip.empty? ? 'sdk-ruby' : tool.to_s.strip
      @request_secret = request_secret.to_s.strip
      @request_secret = nil if @request_secret.empty?
      @client_id = client_id.to_s.strip
      @client_id = nil if @client_id.empty?
      @client_secret = client_secret.to_s.strip
      @client_secret = nil if @client_secret.empty?
      @cached_vault = nil
    end

    def self.from_env(env = ENV)
      new(
        base_url: env['CREDENTIALS_URL'] || env['CREDENTIALS_BASE_URL'] || 'https://credentials.one',
        token: env['CREDENTIALS_TOKEN'] || '',
        decryption_key: env['CREDENTIALS_KEY'],
        tool: env['CREDENTIALS_TOOL'] || 'sdk-ruby',
        request_secret: env['CREDENTIALS_REQUEST_SECRET'],
        client_id: env['CREDENTIALS_CLIENT_ID'],
        client_secret: env['CREDENTIALS_CLIENT_SECRET']
      )
    end

    def local_mode?
      !@decryption_key.nil?
    end

    def list_items(limit: nil, cursor: nil, decrypt: true)
      params = {}
      params['limit'] = limit.to_s if limit
      params['cursor'] = cursor if cursor
      qs = params.empty? ? '' : "?#{URI.encode_www_form(params)}"
      res = request(:get, "/items#{qs}")
      if decrypt && @decryption_key && res['keys']
        vault = ensure_vault(res['keys'])
        (res['items'] || []).each do |row|
          next unless row['encryptedData'] && row['iv']

          row['data'] = Crypto.decrypt_item_payload(row['encryptedData'], row['iv'], row['encryptedAccountKey'], vault)
        rescue Error
          row['data'] = nil
        end
      end
      res
    end

    def list_all_items(page_size: 200, decrypt: true)
      all = []
      cursor = nil
      loop do
        page = list_items(limit: page_size, cursor: cursor, decrypt: decrypt)
        all.concat(page['items'] || [])
        cursor = page['nextCursor']
        break if cursor.nil? || cursor.empty?
      end
      all
    end

    def get_item(id, decrypt: true)
      res = request(:get, "/items/#{URI.encode_www_form_component(id)}")
      if decrypt && @decryption_key && res['encryptedData'] && res['iv']
        vault = ensure_vault(res['keys'])
        res['data'] = Crypto.decrypt_item_payload(res['encryptedData'], res['iv'], res['encryptedAccountKey'], vault)
      end
      res
    end

    def get_item_password(id)
      res = request(:get, "/items/#{URI.encode_www_form_component(id)}/password")
      if res['encryptedData'] && res['iv']
        vault = ensure_vault(res['keys'])
        data = Crypto.decrypt_item_payload(res['encryptedData'], res['iv'], res['encryptedAccountKey'], vault)
        return { 'password' => data['password'], 'data' => data }
      end
      { 'password' => res['password'] }
    end

    def resolve_item(id_or_title)
      return get_item(id_or_title) if UUID_RE.match?(id_or_title)

      items = list_all_items
      exact = items.select { |i| i.dig('data', 'title') == id_or_title }
      return exact.first if exact.length == 1
      raise ValidationError.new("Multiple items match '#{id_or_title}'", 400) if exact.length > 1

      ci = items.select { |i| i.dig('data', 'title').to_s.casecmp?(id_or_title) }
      return ci.first if ci.length == 1
      raise ValidationError.new("Multiple items match '#{id_or_title}'", 400) if ci.length > 1

      raise NotFoundError.new("Item not found: #{id_or_title}", 404)
    end

    def create_item(fields)
      if @decryption_key
        unless @cached_vault
          listed = list_items(limit: 1, decrypt: false)
          ensure_vault(listed['keys'])
        end
        payload = { 'type' => 'login' }.merge(fields)
        sealed = Crypto.encrypt_new_item_payload(payload, @cached_vault)
        created = request(:post, '/items', sealed)
        created['data'] = payload
        return created
      end
      request(:post, '/items', fields)
    end

    def update_item_password(id, new_password)
      path = "/items/#{URI.encode_www_form_component(id)}/password"
      if @decryption_key
        cur = request(:get, path)
        vault = ensure_vault(cur['keys'])
        data = Crypto.decrypt_item_payload(cur['encryptedData'], cur['iv'], cur['encryptedAccountKey'], vault)
        data['password'] = new_password
        item_key = Crypto.resolve_item_key(cur['encryptedAccountKey'], vault)
        sealed = Crypto.seal_gcm(JSON.generate(data).encode('UTF-8'), item_key)
        return request(:put, path, sealed)
      end
      request(:put, path, { 'password' => new_password })
    end

    def delete_item(id)
      request(:delete, "/items/#{URI.encode_www_form_component(id)}")
    end

    def generate(body = { 'type' => 'password' })
      request(:post, '/generate', body)
    end

    private

    def normalize_api_root(base_url)
      trimmed = (base_url.to_s.strip.empty? ? 'https://credentials.one' : base_url.to_s.strip).sub(%r{/+$}, '')
      return trimmed if trimmed.end_with?('/api/v1')
      return "#{trimmed}/v1" if trimmed.end_with?('/api')

      "#{trimmed}/api/v1"
    end

    def ensure_vault(keys)
      return @cached_vault if @cached_vault
      raise AuthenticationError.new('CREDENTIALS_KEY (sf_kek_...) is required', 401) unless @decryption_key
      raise DecryptionError.new('Missing local keys bundle', 422) unless keys

      @cached_vault = Crypto.unwrap_vault_keys(@decryption_key, keys)
    end

    def request(method, path, body = nil)
      uri = URI.parse("#{@api_root}#{path}")
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == 'https'
      http.read_timeout = @timeout
      http.open_timeout = @timeout

      klass = {
        get: Net::HTTP::Get,
        post: Net::HTTP::Post,
        put: Net::HTTP::Put,
        patch: Net::HTTP::Patch,
        delete: Net::HTTP::Delete
      }.fetch(method)

      req = klass.new(uri.request_uri)
      req['Authorization'] = "Bearer #{@token}"
      req['Accept'] = 'application/json'
      req['X-Credentials-Tool'] = @tool
      req['X-Credentials-Secret'] = @request_secret if @request_secret
      if @client_id && @client_secret
        req['X-Client-Id'] = @client_id
        req['X-Client-Secret'] = @client_secret
      end
      if body
        req['Content-Type'] = 'application/json'
        req.body = JSON.generate(body)
      end

      resp = http.request(req)
      parsed = resp.body.to_s.empty? ? {} : JSON.parse(resp.body)
      code = resp.code.to_i
      return parsed if code >= 200 && code < 300

      msg = parsed['error'] || parsed['message'] || "HTTP #{code}"
      case code
      when 400 then raise ValidationError.new(msg, code)
      when 401 then raise AuthenticationError.new(msg, code)
      when 403 then raise ForbiddenError.new(msg, code)
      when 404 then raise NotFoundError.new(msg, code)
      when 422 then raise DecryptionError.new(msg, code)
      when 429 then raise RateLimitError.new(msg, code)
      else raise Error.new(msg, code)
      end
    end
  end
end
