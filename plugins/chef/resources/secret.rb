provides :credentials_one_secret
unified_mode true

property :item, String, name_property: true
property :field, String, default: 'password'
property :destination_path, String, required: true
property :owner, String, default: 'root'
property :group, String, default: 'root'
property :mode, String, default: '0600'

action :sync do
  value = CredentialsOne::Client.from_env_or_node(node).secret(new_resource.item, field: new_resource.field)

  file new_resource.destination_path do
    content value.to_s
    owner new_resource.owner
    group new_resource.group
    mode new_resource.mode
    sensitive true
    action :create
  end
end
