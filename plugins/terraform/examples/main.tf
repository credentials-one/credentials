terraform {
  required_providers {
    credentials-one = {
      source  = "credentials-one/credentials-one"
      version = "~> 1.0.3"
    }
  }
}

# Set CREDENTIALS_URL, CREDENTIALS_TOKEN, and CREDENTIALS_KEY on the runner.
# Use an encrypted state backend with restricted access before applying.
provider "credentials-one" {}

resource "credentials-one_generated_password" "app_secret" {
  preset = "strong"
  length = 32
}

resource "credentials-one_item" "service_account" {
  title    = "Terraform App Secret"
  username = "svc-terraform"
  password = credentials-one_generated_password.app_secret.result
  url      = "https://api.example.com"
}
