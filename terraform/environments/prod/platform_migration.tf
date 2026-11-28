# One-time state address migration from local prod modules to the shared
# CraftedSignal GCP platform module. Keep these until after the first
# successful apply with module.platform.

moved {
  from = module.gke.google_container_cluster.autopilot
  to   = module.platform.google_container_cluster.main
}

moved {
  from = module.cloudsql.google_sql_database_instance.main
  to   = module.platform.google_sql_database_instance.main
}

moved {
  from = module.cloudsql.google_sql_database.app
  to   = module.platform.google_sql_database.app
}

moved {
  from = module.cloudsql.google_sql_database.temporal
  to   = module.platform.google_sql_database.temporal
}

moved {
  from = module.cloudsql.google_sql_database.temporal_visibility
  to   = module.platform.google_sql_database.temporal_visibility
}

moved {
  from = module.cloudsql.google_sql_user.iam_service_accounts["craftedsignal-app@craftedsignal-prod.iam.gserviceaccount.com"]
  to   = module.platform.google_sql_user.iam_service_accounts["app"]
}

moved {
  from = module.cloudsql.google_sql_user.iam_service_accounts["craftedsignal-worker@craftedsignal-prod.iam.gserviceaccount.com"]
  to   = module.platform.google_sql_user.iam_service_accounts["worker"]
}

moved {
  from = module.cloudsql.google_sql_user.iam_service_accounts["craftedsignal-temporal@craftedsignal-prod.iam.gserviceaccount.com"]
  to   = module.platform.google_sql_user.iam_service_accounts["temporal"]
}

moved {
  from = module.cloudsql.google_sql_user.app
  to   = google_sql_user.app_password
}

moved {
  from = module.cloudsql.google_sql_user.temporal
  to   = google_sql_user.temporal_password
}

moved {
  from = module.cloud_armor.google_compute_security_policy.app
  to   = module.platform.google_compute_security_policy.app[0]
}

moved {
  from = module.cloud_armor.google_recaptcha_enterprise_key.app
  to   = module.platform.google_recaptcha_enterprise_key.app[0]
}

removed {
  from = module.cloud_armor.google_project_service.recaptcha

  lifecycle {
    destroy = false
  }
}
