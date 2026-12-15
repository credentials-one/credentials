package provider

import (
	"context"
	"os"

	credentials "github.com/credentials-one/credentials/sdks/go"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ provider.Provider = &CredentialsProvider{}

type CredentialsProvider struct {
	version string
}

type CredentialsProviderModel struct {
	BaseURL       types.String `tfsdk:"base_url"`
	Token         types.String `tfsdk:"token"`
	DecryptionKey types.String `tfsdk:"decryption_key"`
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &CredentialsProvider{version: version}
	}
}

func (p *CredentialsProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "credentials-one"
	resp.Version = p.version
}

func (p *CredentialsProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Zero-knowledge Terraform provider for Credentials (`/api/v1`).",
		Attributes: map[string]schema.Attribute{
			"base_url": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Optional base URL override. Defaults to `https://credentials.one` (or set `CREDENTIALS_URL`).",
			},
			"token": schema.StringAttribute{
				Optional:            true,
				Sensitive:           true,
				MarkdownDescription: "Personal access token `sf_pat_...` (or set `CREDENTIALS_TOKEN`).",
			},
			"decryption_key": schema.StringAttribute{
				Optional:            true,
				Sensitive:           true,
				MarkdownDescription: "Local-mode decryption key `sf_kek_...` (or set `CREDENTIALS_KEY`). Never transmitted to the server.",
			},
		},
	}
}

func (p *CredentialsProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config CredentialsProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	baseURL := os.Getenv("CREDENTIALS_URL")
	if baseURL == "" {
		baseURL = os.Getenv("CREDENTIALS_BASE_URL")
	}
	if !config.BaseURL.IsNull() && !config.BaseURL.IsUnknown() {
		baseURL = config.BaseURL.ValueString()
	}

	token := os.Getenv("CREDENTIALS_TOKEN")
	if !config.Token.IsNull() && !config.Token.IsUnknown() {
		token = config.Token.ValueString()
	}

	dek := os.Getenv("CREDENTIALS_KEY")
	if !config.DecryptionKey.IsNull() && !config.DecryptionKey.IsUnknown() {
		dek = config.DecryptionKey.ValueString()
	}

	if baseURL == "" {
		baseURL = "https://credentials.one"
	}
	if token == "" {
		resp.Diagnostics.AddAttributeError(path.Root("token"), "Missing API Token", "Set token or CREDENTIALS_TOKEN.")
	}
	if resp.Diagnostics.HasError() {
		return
	}

	client, err := credentials.NewClient(credentials.Config{
		BaseURL:       baseURL,
		Token:         token,
		DecryptionKey: dek,
		Tool:          "terraform",
		RequestSecret: os.Getenv("CREDENTIALS_REQUEST_SECRET"),
		ClientID:      os.Getenv("CREDENTIALS_CLIENT_ID"),
		ClientSecret:  os.Getenv("CREDENTIALS_CLIENT_SECRET"),
	})
	if err != nil {
		resp.Diagnostics.AddError("Unable to create Credentials client", err.Error())
		return
	}

	resp.DataSourceData = client
	resp.ResourceData = client
}

func (p *CredentialsProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewItemResource,
		NewItemPasswordResource,
		NewPasswordResource,
	}
}

func (p *CredentialsProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewItemDataSource,
		NewItemsDataSource,
		NewItemPasswordDataSource,
	}
}
