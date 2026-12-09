terraform {
  required_providers {
    credentials-one = {
      source  = "credentials-one/credentials-one"
      version = "~> 1.0"
    }
  }
}

provider "credentials-one" {
  # Uses CREDENTIALS_URL, CREDENTIALS_TOKEN, and CREDENTIALS_KEY from environment
}

data "credentials-one_item" "prod_db" {
  title = "Production Postgres"
}

resource "credentials-one_generated_password" "app_secret" {
  preset = "strong"
  length = 32
}

resource "credentials-one_item" "service_account" {
  title    = "Terraform App Secret"
  username = "svc-terraform"
  password = credentials-one_generated_password.app_secret.result
  url      = "https://api.internal"
}

output "db_username" {
  value = data.credentials-one_item.prod_db.username
}
