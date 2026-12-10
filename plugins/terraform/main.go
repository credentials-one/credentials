package main

import (
	"context"
	"flag"
	"log"

	"github.com/credentials-one/terraform-provider-credentials-one/internal/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
)

var version = "1.0.4"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "set to true to run the provider with support for debuggers like delve")
	flag.Parse()

	opts := providerserver.ServeOpts{
		Address: "registry.terraform.io/credentials-one/credentials-one",
		Debug:   debug,
	}

	if err := providerserver.Serve(context.Background(), provider.New(version), opts); err != nil {
		log.Fatal(err.Error())
	}
}
