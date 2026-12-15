package provider

import (
	"context"
	"fmt"

	credentials "github.com/credentials-one/credentials/sdks/go"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ resource.Resource = &PasswordResource{}

type PasswordResource struct {
	client *credentials.Client
}

type PasswordResourceModel struct {
	ID             types.String  `tfsdk:"id"`
	Type           types.String  `tfsdk:"type"`
	Preset         types.String  `tfsdk:"preset"`
	Length         types.Int64   `tfsdk:"length"`
	Upper          types.Bool    `tfsdk:"upper"`
	Lower          types.Bool    `tfsdk:"lower"`
	Digits         types.Bool    `tfsdk:"digits"`
	Symbols        types.Bool    `tfsdk:"symbols"`
	AvoidAmbiguous types.Bool    `tfsdk:"avoid_ambiguous"`
	ExcludeChars   types.String  `tfsdk:"exclude_chars"`
	MinDigits      types.Int64   `tfsdk:"min_digits"`
	MinSymbols     types.Int64   `tfsdk:"min_symbols"`
	CustomSymbols  types.String  `tfsdk:"custom_symbols"`
	Words          types.Int64   `tfsdk:"words"`
	Separator      types.String  `tfsdk:"separator"`
	Capitalize     types.Bool    `tfsdk:"capitalize"`
	IncludeNumber  types.Bool    `tfsdk:"include_number"`
	Count          types.Int64   `tfsdk:"count"`
	Keepers        types.Map     `tfsdk:"keepers"`
	Result         types.String  `tfsdk:"result"`
	Results        types.List    `tfsdk:"results"`
	EntropyBits    types.Float64 `tfsdk:"entropy_bits"`
	StrengthLabel  types.String  `tfsdk:"strength_label"`
}

func NewPasswordResource() resource.Resource {
	return &PasswordResource{}
}

func (r *PasswordResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_generated_password"
}

func (r *PasswordResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Generates cryptographically strong passwords or passphrases via `/api/v1/generate`.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true},
			"type": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("password"),
				MarkdownDescription: "Generation mode: `password` or `passphrase`.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"preset": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString("strong"),
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"length": schema.Int64Attribute{
				Optional:      true,
				Computed:      true,
				Default:       int64default.StaticInt64(24),
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"upper": schema.BoolAttribute{
				Optional:      true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.RequiresReplace()},
			},
			"lower": schema.BoolAttribute{
				Optional:      true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.RequiresReplace()},
			},
			"digits": schema.BoolAttribute{
				Optional:      true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.RequiresReplace()},
			},
			"symbols": schema.BoolAttribute{
				Optional:      true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.RequiresReplace()},
			},
			"avoid_ambiguous": schema.BoolAttribute{
				Optional:      true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.RequiresReplace()},
			},
			"exclude_chars": schema.StringAttribute{
				Optional:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"min_digits": schema.Int64Attribute{
				Optional:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"min_symbols": schema.Int64Attribute{
				Optional:      true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"custom_symbols": schema.StringAttribute{
				Optional:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"words": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Number of words when `type = \"passphrase\"`.",
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"separator": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Word separator when `type = \"passphrase\"` (`-`, `.`, `_`, or space).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"capitalize": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "Capitalize words when `type = \"passphrase\"`.",
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.RequiresReplace()},
			},
			"include_number": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "Include a digit in the passphrase when `type = \"passphrase\"`.",
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.RequiresReplace()},
			},
			"count": schema.Int64Attribute{
				Optional:      true,
				Computed:      true,
				Default:       int64default.StaticInt64(1),
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"keepers": schema.MapAttribute{
				Optional:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Arbitrary map of values that, when changed, triggers regeneration.",
				PlanModifiers:       []planmodifier.Map{mapplanmodifier.RequiresReplace()},
			},
			"result":         schema.StringAttribute{Computed: true, Sensitive: true},
			"results":        schema.ListAttribute{Computed: true, Sensitive: true, ElementType: types.StringType},
			"entropy_bits":   schema.Float64Attribute{Computed: true},
			"strength_label": schema.StringAttribute{Computed: true},
		},
	}
}

func (r *PasswordResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *PasswordResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan PasswordResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	genType := plan.Type.ValueString()
	if genType == "" {
		genType = "password"
	}
	count := int(plan.Count.ValueInt64())
	if count <= 0 {
		count = 1
	}

	options := map[string]any{}
	genReq := credentials.GenerateRequest{
		Type:  genType,
		Count: count,
	}

	if genType == "passphrase" {
		if !plan.Words.IsNull() && !plan.Words.IsUnknown() {
			options["words"] = plan.Words.ValueInt64()
		}
		if !plan.Separator.IsNull() && !plan.Separator.IsUnknown() {
			options["separator"] = plan.Separator.ValueString()
		}
		if !plan.Capitalize.IsNull() && !plan.Capitalize.IsUnknown() {
			options["capitalize"] = plan.Capitalize.ValueBool()
		}
		if !plan.IncludeNumber.IsNull() && !plan.IncludeNumber.IsUnknown() {
			options["includeNumber"] = plan.IncludeNumber.ValueBool()
		}
	} else {
		genReq.Preset = plan.Preset.ValueString()
		if !plan.Length.IsNull() && !plan.Length.IsUnknown() {
			options["length"] = plan.Length.ValueInt64()
		}
		if !plan.Upper.IsNull() && !plan.Upper.IsUnknown() {
			options["upper"] = plan.Upper.ValueBool()
		}
		if !plan.Lower.IsNull() && !plan.Lower.IsUnknown() {
			options["lower"] = plan.Lower.ValueBool()
		}
		if !plan.Digits.IsNull() && !plan.Digits.IsUnknown() {
			options["digits"] = plan.Digits.ValueBool()
		}
		if !plan.Symbols.IsNull() && !plan.Symbols.IsUnknown() {
			options["symbols"] = plan.Symbols.ValueBool()
		}
		if !plan.AvoidAmbiguous.IsNull() && !plan.AvoidAmbiguous.IsUnknown() {
			options["avoidAmbiguous"] = plan.AvoidAmbiguous.ValueBool()
		}
		if !plan.ExcludeChars.IsNull() && !plan.ExcludeChars.IsUnknown() {
			options["excludeChars"] = plan.ExcludeChars.ValueString()
		}
		if !plan.MinDigits.IsNull() && !plan.MinDigits.IsUnknown() {
			options["minDigits"] = plan.MinDigits.ValueInt64()
		}
		if !plan.MinSymbols.IsNull() && !plan.MinSymbols.IsUnknown() {
			options["minSymbols"] = plan.MinSymbols.ValueInt64()
		}
		if !plan.CustomSymbols.IsNull() && !plan.CustomSymbols.IsUnknown() {
			options["customSymbols"] = plan.CustomSymbols.ValueString()
		}
	}
	if len(options) > 0 {
		genReq.Options = options
	}

	gen, err := r.client.Generate(ctx, genReq)
	if err != nil || len(gen.Results) == 0 {
		resp.Diagnostics.AddError("Password generation failed", fmt.Sprintf("%v", err))
		return
	}

	values := make([]string, 0, len(gen.Results))
	for _, entry := range gen.Results {
		values = append(values, entry.Value)
	}
	listVal, diags := types.ListValueFrom(ctx, types.StringType, values)
	resp.Diagnostics.Append(diags...)

	plan.ID = types.StringValue("generated")
	plan.Result = types.StringValue(gen.Results[0].Value)
	plan.Results = listVal

	plan.EntropyBits = types.Float64Null()
	plan.StrengthLabel = types.StringNull()
	if m := gen.Results[0].Metrics; m != nil {
		if eb, ok := m["entropyBits"].(float64); ok {
			plan.EntropyBits = types.Float64Value(eb)
		}
		if st, ok := m["strength"].(map[string]any); ok {
			if lbl, ok2 := st["label"].(string); ok2 && lbl != "" {
				plan.StrengthLabel = types.StringValue(lbl)
			}
		}
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *PasswordResource) Read(_ context.Context, _ resource.ReadRequest, _ *resource.ReadResponse) {}
func (r *PasswordResource) Update(_ context.Context, _ resource.UpdateRequest, _ *resource.UpdateResponse) {
}
func (r *PasswordResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
}
