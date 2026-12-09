module github.com/credentials-one/terraform-provider-credentials-one

go 1.22

require (
	github.com/credentials-one/credentials/sdks/go v1.0.0
	github.com/hashicorp/terraform-plugin-framework v1.13.0
)

replace github.com/credentials-one/credentials/sdks/go => ../../sdks/go
