# gcp-infrastructure/terraform/environments/shared/billing_export.tf
#
# Cloud Billing -> BigQuery export destination plus a cost-by-service view that
# powers a Looker Studio cost dashboard. Lives in the shared project because that
# is where the billing account and the monthly budget (see main.tf) are managed.
#
# IMPORTANT - one manual step is unavoidable. There is no GCP API or Terraform
# resource that toggles the "standard usage cost" BigQuery export ON; it is a
# billing-account setting flipped once in the Console:
#
#   Billing -> Billing export -> BigQuery export -> Standard usage cost ->
#   Edit settings -> Project: craftedsignal-shared, Dataset: billing_export -> Save
#
# After saving, GCP auto-grants its billing export service agent write access to
# this dataset and starts landing data within a few hours. The first daily table
# is gcp_billing_export_v1_<BILLING_ACCOUNT_ID with dashes turned to underscores>.
# Once that table exists, set enable_billing_export_view = true to create the
# cost view, then point Looker Studio at it via the output URL.

resource "google_project_service" "bigquery" {
  project            = var.project_id
  service            = "bigquery.googleapis.com"
  disable_on_destroy = false
}

resource "google_project_service" "bigquery_data_transfer" {
  project            = var.project_id
  service            = "bigquerydatatransfer.googleapis.com"
  disable_on_destroy = false
}

resource "google_bigquery_dataset" "billing_export" {
  project       = var.project_id
  dataset_id    = "billing_export"
  friendly_name = "Cloud Billing export"
  description   = "Standard usage cost export for billing account ${var.billing_account}. Export is enabled manually in the Billing console (see billing_export.tf header)."
  location      = "EU"

  # Billing history must persist: never auto-expire tables, never drop on destroy.
  delete_contents_on_destroy = false

  labels = {
    managed-by = "terraform"
    purpose    = "billing-export"
  }

  depends_on = [
    google_project_service.bigquery,
    google_project_service.bigquery_data_transfer,
  ]
}

# Net-cost-by-service-per-day view that the Looker Studio dashboard reads.
# Gated behind enable_billing_export_view because it references the export table,
# which does not exist until the manual Console toggle has run and the first day
# of data has landed. BigQuery validates a view's source tables at creation and
# fails if they are missing, so this stays count=0 until the flag is flipped.
locals {
  billing_export_table = "gcp_billing_export_v1_${replace(var.billing_account, "-", "_")}"
}

resource "google_bigquery_table" "cost_by_service" {
  count = var.enable_billing_export_view ? 1 : 0

  project             = var.project_id
  dataset_id          = google_bigquery_dataset.billing_export.dataset_id
  table_id            = "cost_by_service_daily"
  deletion_protection = false
  description         = "Net daily cost per project per service (credits applied). Source for the Looker Studio cost dashboard."

  view {
    use_legacy_sql = false
    query          = <<-SQL
      SELECT
        DATE(usage_start_time)                                                    AS usage_date,
        project.id                                                                AS project_id,
        service.description                                                       AS service,
        currency,
        SUM(cost)                                                                 AS gross_cost,
        SUM(IFNULL((SELECT SUM(c.amount) FROM UNNEST(credits) c), 0))             AS credits,
        SUM(cost) + SUM(IFNULL((SELECT SUM(c.amount) FROM UNNEST(credits) c), 0)) AS net_cost
      FROM `${var.project_id}.${google_bigquery_dataset.billing_export.dataset_id}.${local.billing_export_table}`
      GROUP BY usage_date, project_id, service, currency
    SQL
  }
}
