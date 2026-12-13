terraform {
  required_version = ">= 1.11.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.10"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.19"
    }
  }
  # Supply the existing protected state bucket and an isolated prefix at init.
  # This environment never reads/mutates prod or shared state.
  backend "gcs" {}
}

provider "google" {
  project = var.project_id
  region  = var.region
}
provider "cloudflare" {}
