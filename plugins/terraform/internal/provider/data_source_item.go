package provider

import (
	"context"
	"fmt"

	credentials "github.com/credentials-one/credentials/sdks/go"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ datasource.DataSource = &ItemDataSource{}

type ItemDataSource struct {
	client *credentials.Client
}

type ItemDataSourceModel struct {
	ID       types.String `tfsdk:"id"`
	Title    types.String `tfsdk:"title"`
	Username types.String `tfsdk:"username"`
	Password types.String `tfsdk:"password"`
	URL      types.String `tfsdk:"url"`
	Notes    types.String `tfsdk:"notes"`
	TOTP     types.String `tfsdk:"totp"`
}

func NewItemDataSource() datasource.DataSource {
	return &ItemDataSource{}
}

func (d *ItemDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_item"
}

func (d *ItemDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Fetches and decrypts a Credentials vault item by `id` or `title`.",
		Attributes: map[string]schema.Attribute{
			"id":       schema.StringAttribute{Optional: true, Computed: true},
			"title":    schema.StringAttribute{Optional: true, Computed: true},
			"username": schema.StringAttribute{Computed: true},
			"password": schema.StringAttribute{Computed: true, Sensitive: true},
			"url":      schema.StringAttribute{Computed: true},
			"notes":    schema.StringAttribute{Computed: true, Sensitive: true},
			"totp":     schema.StringAttribute{Computed: true, Sensitive: true},
		},
	}
}

func (d *ItemDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := req.ProviderData.(*credentials.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Data Source Configure Type", fmt.Sprintf("Expected *credentials.Client, got %T", req.ProviderData))
		return
	}
	d.client = client
}

func (d *ItemDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var state ItemDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	ref := state.ID.ValueString()
	if ref == "" {
		ref = state.Title.ValueString()
	}
	if ref == "" {
		resp.Diagnostics.AddError("Missing lookup key", "Specify either `id` or `title`.")
		return
	}

	item, err := d.client.ResolveItem(ctx, ref)
	if err != nil {
		resp.Diagnostics.AddError("Failed to read vault item", err.Error())
		return
	}

	pw, data, err := d.client.GetItemPassword(ctx, item.ID)
	if err != nil {
		resp.Diagnostics.AddError("Failed to read item password", err.Error())
		return
	}
	if data == nil {
		data = item.Data
	}

	state.ID = types.StringValue(item.ID)
	state.Title = stringAttr(data["title"])
	state.Username = stringAttr(data["username"])
	state.Password = types.StringValue(pw)
	state.URL = stringAttr(data["url"])
	state.Notes = stringAttr(data["notes"])
	state.TOTP = stringAttr(data["totp"])

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func stringAttr(v any) types.String {
	if s, ok := v.(string); ok && s != "" {
		return types.StringValue(s)
	}
	return types.StringNull()
}
