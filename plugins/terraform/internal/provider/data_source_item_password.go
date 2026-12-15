package provider

import (
	"context"
	"fmt"

	credentials "github.com/credentials-one/credentials/sdks/go"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ datasource.DataSource = &ItemPasswordDataSource{}

type ItemPasswordDataSource struct {
	client *credentials.Client
}

type ItemPasswordDataSourceModel struct {
	ItemID   types.String `tfsdk:"item_id"`
	Password types.String `tfsdk:"password"`
}

func NewItemPasswordDataSource() datasource.DataSource {
	return &ItemPasswordDataSource{}
}

func (d *ItemPasswordDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_item_password"
}

func (d *ItemPasswordDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads an item's password directly via `GET /api/v1/items/{id}/password` (requires only the `read:password` scope).",
		Attributes: map[string]schema.Attribute{
			"item_id":  schema.StringAttribute{Required: true, MarkdownDescription: "UUID of the vault item."},
			"password": schema.StringAttribute{Computed: true, Sensitive: true, MarkdownDescription: "Decrypted password value."},
		},
	}
}

func (d *ItemPasswordDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *ItemPasswordDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var state ItemPasswordDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	pw, _, err := d.client.GetItemPassword(ctx, state.ItemID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to read item password", err.Error())
		return
	}

	state.Password = types.StringValue(pw)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
