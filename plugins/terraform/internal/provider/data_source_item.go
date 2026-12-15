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
	ID              types.String `tfsdk:"id"`
	Title           types.String `tfsdk:"title"`
	Type            types.String `tfsdk:"type"`
	Username        types.String `tfsdk:"username"`
	Password        types.String `tfsdk:"password"`
	URL             types.String `tfsdk:"url"`
	Notes           types.String `tfsdk:"notes"`
	TOTP            types.String `tfsdk:"totp"`
	Tags            types.List   `tfsdk:"tags"`
	IsFavorite      types.Bool   `tfsdk:"is_favorite"`
	FolderID        types.String `tfsdk:"folder_id"`
	CollectionID    types.String `tfsdk:"collection_id"`
	CreatedAt       types.String `tfsdk:"created_at"`
	UpdatedAt       types.String `tfsdk:"updated_at"`
	Decrypt         types.Bool   `tfsdk:"decrypt"`
	IncludePassword types.Bool   `tfsdk:"include_password"`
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
			"id":               schema.StringAttribute{Optional: true, Computed: true},
			"title":            schema.StringAttribute{Optional: true, Computed: true},
			"type":             schema.StringAttribute{Computed: true},
			"username":         schema.StringAttribute{Computed: true},
			"password":         schema.StringAttribute{Computed: true, Sensitive: true},
			"url":              schema.StringAttribute{Computed: true},
			"notes":            schema.StringAttribute{Computed: true, Sensitive: true},
			"totp":             schema.StringAttribute{Computed: true, Sensitive: true},
			"tags":             schema.ListAttribute{Computed: true, ElementType: types.StringType},
			"is_favorite":      schema.BoolAttribute{Computed: true},
			"folder_id":        schema.StringAttribute{Computed: true},
			"collection_id":    schema.StringAttribute{Computed: true},
			"created_at":       schema.StringAttribute{Computed: true},
			"updated_at":       schema.StringAttribute{Computed: true},
			"decrypt":          schema.BoolAttribute{Optional: true, MarkdownDescription: "Decrypt local-mode ciphertext when a decryption key is configured (default `true`)."},
			"include_password": schema.BoolAttribute{Optional: true, MarkdownDescription: "Also call `/items/:id/password` when password is not already decrypted (default `true`)."},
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

	decrypt := true
	if !state.Decrypt.IsNull() && !state.Decrypt.IsUnknown() {
		decrypt = state.Decrypt.ValueBool()
	}
	includePassword := true
	if !state.IncludePassword.IsNull() && !state.IncludePassword.IsUnknown() {
		includePassword = state.IncludePassword.ValueBool()
	}

	var item *credentials.VaultItem
	var err error
	if !decrypt && !state.ID.IsNull() && state.ID.ValueString() != "" {
		item, err = d.client.GetItemWithOptions(ctx, state.ID.ValueString(), false)
	} else {
		item, err = d.client.ResolveItem(ctx, ref)
	}
	if err != nil {
		resp.Diagnostics.AddError("Failed to read vault item", err.Error())
		return
	}

	data := item.Data
	pw := ""
	if data != nil {
		if s, ok := data["password"].(string); ok {
			pw = s
		}
	}
	if decrypt && includePassword && pw == "" {
		fetchedPw, pwData, pwErr := d.client.GetItemPassword(ctx, item.ID)
		if pwErr != nil {
			resp.Diagnostics.AddError("Failed to read item password", pwErr.Error())
			return
		}
		if pwData != nil {
			data = pwData
		}
		pw = fetchedPw
	}

	state.ID = types.StringValue(item.ID)
	state.IsFavorite = types.BoolValue(item.IsFavorite)
	state.FolderID = ptrStringAttr(item.FolderID)
	state.CollectionID = ptrStringAttr(item.CollectionID)
	state.CreatedAt = stringAttr(item.CreatedAt)
	state.UpdatedAt = stringAttr(item.UpdatedAt)

	if data != nil {
		state.Type = stringAttr(data["type"])
		state.Title = stringAttr(data["title"])
		state.Username = stringAttr(data["username"])
		state.URL = stringAttr(data["url"])
		state.Notes = stringAttr(data["notes"])
		state.TOTP = stringAttr(data["totp"])
		tagsList, diags := tagsAttr(ctx, data["tags"])
		resp.Diagnostics.Append(diags...)
		state.Tags = tagsList
	} else {
		state.Type = types.StringNull()
		state.Username = types.StringNull()
		state.URL = types.StringNull()
		state.Notes = types.StringNull()
		state.TOTP = types.StringNull()
		state.Tags = types.ListNull(types.StringType)
	}
	if pw != "" {
		state.Password = types.StringValue(pw)
	} else {
		state.Password = types.StringNull()
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func stringAttr(v any) types.String {
	if s, ok := v.(string); ok && s != "" {
		return types.StringValue(s)
	}
	return types.StringNull()
}

func ptrStringAttr(p *string) types.String {
	if p == nil || *p == "" {
		return types.StringNull()
	}
	return types.StringValue(*p)
}

func tagsAttr(ctx context.Context, v any) (types.List, diagList) {
	raw, ok := v.([]any)
	if !ok || len(raw) == 0 {
		if strSlice, ok2 := v.([]string); ok2 && len(strSlice) > 0 {
			return types.ListValueFrom(ctx, types.StringType, strSlice)
		}
		return types.ListNull(types.StringType), nil
	}
	strs := make([]string, 0, len(raw))
	for _, entry := range raw {
		if s, ok := entry.(string); ok {
			strs = append(strs, s)
		}
	}
	return types.ListValueFrom(ctx, types.StringType, strs)
}
