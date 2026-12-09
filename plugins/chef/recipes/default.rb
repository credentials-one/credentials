# Example recipe demonstrating zero-knowledge secret usage in Chef (sensitive: true)
#
# credentials_secret 'Production DB' do
#   field 'password'
#   destination_path '/etc/app/db_password'
#   mode '0600'
# end
