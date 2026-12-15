package provider

import (
	"context"
	"errors"
	"fmt"

	credentials "github.com/credentials-one/credentials/sdks/go"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ resource.Resource = &ItemPasswordResource{}

type ItemPasswordResource struct {
	client *credentials.Client
}

type ItemPasswordResourceModel struct {
	ID        types.String `tfsdk:"id"`
	ItemID    types.String `tfsdk:"item_id"`
	Password  types.String `tfsdk:"password"`
	UpdatedAt types.String `tfsdk:"updated_at"`
}

func NewItemPasswordResource() resource.Resource {
	return &ItemPasswordResource{}
}

func (r *ItemPasswordResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_item_password"
}

func (r *ItemPasswordResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Rotates or manages only the password of an existing Credentials vault item via `PUT /api/v1/items/{id}/password` while preserving all other item fields.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"item_id": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "UUID of the existing vault item.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"password": schema.StringAttribute{
				Required:            true,
				Sensitive:           true,
				MarkdownDescription: "New password value to set on the item.",
			},
			"updated_at": schema.StringAttribute{
				Computed: true,
			},
		},
	}
}

func (r *ItemPasswordResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *ItemPasswordResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan ItemPasswordResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updated, err := r.client.UpdateItemPassword(ctx, plan.ItemID.ValueString(), plan.Password.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to update item password", err.Error())
		return
	}
	plan.ID = types.StringValue(plan.ItemID.ValueString())
	plan.UpdatedAt = stringAttr(updated.UpdatedAt)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *ItemPasswordResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state ItemPasswordResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	pw, _, err := r.client.GetItemPassword(ctx, state.ItemID.ValueString())
	if err != nil {
		if errors.Is(err, credentials.ErrNotFound) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Failed to read item password", err.Error())
		return
	}
	if pw != "" {
		state.Password = types.StringValue(pw)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ItemPasswordResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan ItemPasswordResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updated, err := r.client.UpdateItemPassword(ctx, plan.ItemID.ValueString(), plan.Password.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to update item password", err.Error())
		return
	}
	plan.UpdatedAt = stringAttr(updated.UpdatedAt)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *ItemPasswordResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
	// Intentionally does not delete the underlying vault item; removes password management from state only.
}
