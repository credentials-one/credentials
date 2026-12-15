package provider

import (
	"context"
	"errors"
	"fmt"

	credentials "github.com/credentials-one/credentials/sdks/go"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                = &ItemResource{}
	_ resource.ResourceWithImportState = &ItemResource{}
)

type ItemResource struct {
	client *credentials.Client
}

type ItemResourceModel struct {
	ID           types.String `tfsdk:"id"`
	Type         types.String `tfsdk:"type"`
	Title        types.String `tfsdk:"title"`
	Username     types.String `tfsdk:"username"`
	Password     types.String `tfsdk:"password"`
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

func NewItemResource() resource.Resource {
	return &ItemResource{}
}

func (r *ItemResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_item"
}

func (r *ItemResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a personal Credentials.one vault item encrypted client-side in local mode.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"type":          schema.StringAttribute{Optional: true},
			"title":         schema.StringAttribute{Required: true},
			"username":      schema.StringAttribute{Optional: true},
			"password":      schema.StringAttribute{Optional: true, Sensitive: true},
			"url":           schema.StringAttribute{Optional: true},
			"notes":         schema.StringAttribute{Optional: true, Sensitive: true},
			"totp":          schema.StringAttribute{Optional: true, Sensitive: true},
			"tags":          schema.ListAttribute{Optional: true, ElementType: types.StringType},
			"is_favorite":   schema.BoolAttribute{Optional: true, Computed: true},
			"folder_id":     schema.StringAttribute{Optional: true},
			"collection_id": schema.StringAttribute{Computed: true},
			"created_at":    schema.StringAttribute{Computed: true},
			"updated_at":    schema.StringAttribute{Computed: true},
		},
	}
}

func (r *ItemResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := req.ProviderData.(*credentials.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Resource Configure Type", fmt.Sprintf("Expected *credentials.Client, got %T", req.ProviderData))
		return
	}
	r.client = client
}

func optString(attr types.String) string {
	if attr.IsNull() || attr.IsUnknown() {
		return ""
	}
	return attr.ValueString()
}

func (r *ItemResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan ItemResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	input := credentials.CreateItemInput{
		Type:     optString(plan.Type),
		Title:    plan.Title.ValueString(),
		Username: optString(plan.Username),
		Password: optString(plan.Password),
		URL:      optString(plan.URL),
		Notes:    optString(plan.Notes),
		TOTP:     optString(plan.TOTP),
	}
	if !plan.Tags.IsNull() && !plan.Tags.IsUnknown() {
		var tags []string
		resp.Diagnostics.Append(plan.Tags.ElementsAs(ctx, &tags, false)...)
		if resp.Diagnostics.HasError() {
			return
		}
		input.Tags = tags
	}
	if !plan.IsFavorite.IsNull() && !plan.IsFavorite.IsUnknown() {
		fav := plan.IsFavorite.ValueBool()
		input.IsFavorite = &fav
	}
	if !plan.FolderID.IsNull() && !plan.FolderID.IsUnknown() {
		fid := plan.FolderID.ValueString()
		input.FolderID = &fid
	}

	created, err := r.client.CreateItem(ctx, input)
	if err != nil {
		resp.Diagnostics.AddError("Failed to create item", err.Error())
		return
	}
	plan.ID = types.StringValue(created.ID)
	plan.IsFavorite = types.BoolValue(created.IsFavorite)
	plan.CollectionID = ptrStringAttr(created.CollectionID)
	plan.CreatedAt = stringAttr(created.CreatedAt)
	plan.UpdatedAt = stringAttr(created.UpdatedAt)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *ItemResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state ItemResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	item, err := r.client.GetItem(ctx, state.ID.ValueString())
	if err != nil {
		if errors.Is(err, credentials.ErrNotFound) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to read item", err.Error())
		return
	}
	pw, data, err := r.client.GetItemPassword(ctx, state.ID.ValueString())
	if err == nil {
		if data != nil {
			item.Data = data
		}
		if pw != "" {
			state.Password = types.StringValue(pw)
		}
	}
	state.IsFavorite = types.BoolValue(item.IsFavorite)
	state.FolderID = ptrStringAttr(item.FolderID)
	state.CollectionID = ptrStringAttr(item.CollectionID)
	state.CreatedAt = stringAttr(item.CreatedAt)
	state.UpdatedAt = stringAttr(item.UpdatedAt)
	if item.Data != nil {
		if !state.Type.IsNull() {
			state.Type = stringAttr(item.Data["type"])
		}
		state.Title = stringAttr(item.Data["title"])
		state.Username = stringAttr(item.Data["username"])
		state.URL = stringAttr(item.Data["url"])
		state.Notes = stringAttr(item.Data["notes"])
		state.TOTP = stringAttr(item.Data["totp"])
		if !state.Tags.IsNull() || item.Data["tags"] != nil {
			tagsList, diags := tagsAttr(ctx, item.Data["tags"])
			resp.Diagnostics.Append(diags...)
			state.Tags = tagsList
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ItemResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan ItemResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	patch := map[string]any{
		"title": plan.Title.ValueString(),
	}
	if !plan.Type.IsNull() && !plan.Type.IsUnknown() {
		patch["type"] = plan.Type.ValueString()
	}
	if !plan.Username.IsNull() && !plan.Username.IsUnknown() {
		patch["username"] = plan.Username.ValueString()
	}
	if !plan.Password.IsNull() && !plan.Password.IsUnknown() {
		patch["password"] = plan.Password.ValueString()
	}
	if !plan.URL.IsNull() && !plan.URL.IsUnknown() {
		patch["url"] = plan.URL.ValueString()
	}
	if !plan.Notes.IsNull() && !plan.Notes.IsUnknown() {
		patch["notes"] = plan.Notes.ValueString()
	}
	if !plan.TOTP.IsNull() && !plan.TOTP.IsUnknown() {
		patch["totp"] = plan.TOTP.ValueString()
	}
	if !plan.Tags.IsNull() && !plan.Tags.IsUnknown() {
		var tags []string
		resp.Diagnostics.Append(plan.Tags.ElementsAs(ctx, &tags, false)...)
		if resp.Diagnostics.HasError() {
			return
		}
		patch["tags"] = tags
	}
	if !plan.IsFavorite.IsNull() && !plan.IsFavorite.IsUnknown() {
		patch["isFavorite"] = plan.IsFavorite.ValueBool()
	}
	if !plan.FolderID.IsNull() && !plan.FolderID.IsUnknown() {
		patch["folderId"] = plan.FolderID.ValueString()
	}
	updated, err := r.client.UpdateItem(ctx, plan.ID.ValueString(), patch)
	if err != nil {
		resp.Diagnostics.AddError("Failed to update item", err.Error())
		return
	}
	plan.IsFavorite = types.BoolValue(updated.IsFavorite)
	plan.CollectionID = ptrStringAttr(updated.CollectionID)
	plan.CreatedAt = stringAttr(updated.CreatedAt)
	plan.UpdatedAt = stringAttr(updated.UpdatedAt)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *ItemResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state ItemResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if _, err := r.client.DeleteItem(ctx, state.ID.ValueString()); err != nil && !errors.Is(err, credentials.ErrNotFound) {
		resp.Diagnostics.AddError("Failed to delete item", err.Error())
	}
}

func (r *ItemResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
