# @summary Example Puppet class consuming Credentials.one secrets via Deferred()
#
# @example
#   $db_pass = Deferred('credentials_one::secret', ['Production Postgres', 'password'])
#   file { '/etc/app/db_password':
#     ensure  => file,
#     mode    => '0600',
#     content => $db_pass,
#   }
class credentials_one (
  Optional[String] $base_url = undef,
) {
  # Configure CREDENTIALS_TOKEN and CREDENTIALS_KEY on the agent (defaults to https://credentials.one)
  # so Deferred('credentials_one::secret', [...]) decrypts strictly on the agent node.
}
