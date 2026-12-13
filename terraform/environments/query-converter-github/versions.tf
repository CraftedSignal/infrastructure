terraform {
  required_version = ">= 1.11.0"
  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.0"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.19"
    }
  }
  backend "gcs" {}
}
provider "github" {
  owner = "CraftedSignal"
}
provider "cloudflare" {}
