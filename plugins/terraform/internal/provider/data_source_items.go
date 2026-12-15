package provider

import (
	"context"
	"fmt"

	credentials "github.com/credentials-one/credentials/sdks/go"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type diagList = diag.Diagnostics

var _ datasource.DataSource = &ItemsDataSource{}

type ItemsDataSource struct {
	client *credentials.Client
}

type ItemsDataSourceItemModel struct {
	ID           types.String `tfsdk:"id"`
	Type         types.String `tfsdk:"type"`
	Title        types.String `tfsdk:"title"`
	Username     types.String `tfsdk:"username"`
	URL          types.String `tfsdk:"url"`
	Notes        types.String `tfsdk:"notes"`
	TOTP         types.String `tfsdk:"totp"`
	Tags         types.List   `tfsdk:"tags"`
	IsFavorite   types.Bool   `tfsdk:"is_favorite"`
	FolderID     types.String `tfsdk:"folder_id"`
	CollectionID types.String `tfsdk:"collection_id"`
	CreatedAt    types.String `tfsdk:"created_at"`
	UpdatedAt    types.String `tfsdk:"updated_at"`
}

type ItemsDataSourceModel struct {
	Query      types.String               `tfsdk:"query"`
	Limit      types.Int64                `tfsdk:"limit"`
	Cursor     types.String               `tfsdk:"cursor"`
	PageSize   types.Int64                `tfsdk:"page_size"`
	Decrypt    types.Bool                 `tfsdk:"decrypt"`
	NextCursor types.String               `tfsdk:"next_cursor"`
	Items      []ItemsDataSourceItemModel `tfsdk:"items"`
}

func NewItemsDataSource() datasource.DataSource {
	return &ItemsDataSource{}
}

func (d *ItemsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_items"
}

func (d *ItemsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists or searches Credentials vault items (paginated `list_items`, full `list_all_items`, or `find_items` by query).",
		Attributes: map[string]schema.Attribute{
			"query":       schema.StringAttribute{Optional: true, MarkdownDescription: "Case-insensitive substring search across title, URL, and username."},
			"limit":       schema.Int64Attribute{Optional: true, MarkdownDescription: "Maximum items to return in a single page (`list_items`)."},
			"cursor":      schema.StringAttribute{Optional: true, MarkdownDescription: "Pagination cursor from a previous `next_cursor`."},
			"page_size":   schema.Int64Attribute{Optional: true, MarkdownDescription: "Page size when fetching all pages (1-500, default `200`)."},
			"decrypt":     schema.BoolAttribute{Optional: true, MarkdownDescription: "Decrypt local-mode items when a decryption key is available (default `true`)."},
			"next_cursor": schema.StringAttribute{Computed: true, MarkdownDescription: "Cursor for the next page when `limit` or `cursor` is specified."},
			"items": schema.ListNestedAttribute{
				Computed: true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id":            schema.StringAttribute{Computed: true},
						"type":          schema.StringAttribute{Computed: true},
						"title":         schema.StringAttribute{Computed: true},
						"username":      schema.StringAttribute{Computed: true},
						"url":           schema.StringAttribute{Computed: true},
						"notes":         schema.StringAttribute{Computed: true, Sensitive: true},
						"totp":          schema.StringAttribute{Computed: true, Sensitive: true},
						"tags":          schema.ListAttribute{Computed: true, ElementType: types.StringType},
						"is_favorite":   schema.BoolAttribute{Computed: true},
						"folder_id":     schema.StringAttribute{Computed: true},
						"collection_id": schema.StringAttribute{Computed: true},
						"created_at":    schema.StringAttribute{Computed: true},
						"updated_at":    schema.StringAttribute{Computed: true},
					},
				},
			},
		},
	}
}

func (d *ItemsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *ItemsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var state ItemsDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	decrypt := true
	if !state.Decrypt.IsNull() && !state.Decrypt.IsUnknown() {
		decrypt = state.Decrypt.ValueBool()
	}

	var rawItems []credentials.VaultItem
	var nextCursor *string
	var err error

	if !state.Query.IsNull() && !state.Query.IsUnknown() {
		rawItems, err = d.client.FindItems(ctx, state.Query.ValueString())
	} else if (!state.Limit.IsNull() && !state.Limit.IsUnknown()) || (!state.Cursor.IsNull() && !state.Cursor.IsUnknown()) {
		dec := decrypt
		opts := &credentials.ListItemsOptions{Decrypt: &dec}
		if !state.Limit.IsNull() && !state.Limit.IsUnknown() {
			opts.Limit = int(state.Limit.ValueInt64())
		}
		if !state.Cursor.IsNull() && !state.Cursor.IsUnknown() {
			opts.Cursor = state.Cursor.ValueString()
		}
		page, pageErr := d.client.ListItems(ctx, opts)
		err = pageErr
		if page != nil {
			rawItems = page.Items
			nextCursor = page.NextCursor
		}
	} else {
		pageSize := 200
		if !state.PageSize.IsNull() && !state.PageSize.IsUnknown() {
			pageSize = int(state.PageSize.ValueInt64())
		}
		rawItems, err = d.client.ListAllItemsWithOptions(ctx, pageSize, decrypt)
	}

	if err != nil {
		resp.Diagnostics.AddError("Failed to list vault items", err.Error())
		return
	}

	state.NextCursor = ptrStringAttr(nextCursor)
	state.Items = make([]ItemsDataSourceItemModel, 0, len(rawItems))
	for _, it := range rawItems {
		row := ItemsDataSourceItemModel{
			ID:           types.StringValue(it.ID),
			IsFavorite:   types.BoolValue(it.IsFavorite),
			FolderID:     ptrStringAttr(it.FolderID),
			CollectionID: ptrStringAttr(it.CollectionID),
			CreatedAt:    stringAttr(it.CreatedAt),
			UpdatedAt:    stringAttr(it.UpdatedAt),
		}
		if it.Data != nil {
			row.Type = stringAttr(it.Data["type"])
			row.Title = stringAttr(it.Data["title"])
			row.Username = stringAttr(it.Data["username"])
			row.URL = stringAttr(it.Data["url"])
			row.Notes = stringAttr(it.Data["notes"])
			row.TOTP = stringAttr(it.Data["totp"])
			tagsList, diags := tagsAttr(ctx, it.Data["tags"])
			resp.Diagnostics.Append(diags...)
			row.Tags = tagsList
		} else {
			row.Type = types.StringNull()
			row.Title = types.StringNull()
			row.Username = types.StringNull()
			row.URL = types.StringNull()
			row.Notes = types.StringNull()
			row.TOTP = types.StringNull()
			row.Tags = types.ListNull(types.StringType)
		}
		state.Items = append(state.Items, row)
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
