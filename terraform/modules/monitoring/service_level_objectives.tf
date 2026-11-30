locals {
  # Select the GKE app ingress URL map; other load balancers share this project.
  app_lb_resource_filter = <<-EOT
    resource.type="https_lb_rule"
    AND resource.labels.url_map_name=monitoring.regex.full_match("k8s2-um-.*-craftedsignal-craftedsignal-.*")
  EOT

  app_request_count_filter = <<-EOT
    ${local.app_lb_resource_filter}
    AND metric.type="loadbalancing.googleapis.com/https/request_count"
  EOT

  app_latency_filter = <<-EOT
    ${local.app_lb_resource_filter}
    AND metric.type="loadbalancing.googleapis.com/https/total_latencies"
  EOT

  app_slo_burn_alerts = {
    "availability-fast" = {
      slo_id    = google_monitoring_slo.app_availability.slo_id
      slo_name  = "availability"
      severity  = "CRITICAL"
      burn_rate = 14.4
      lookbacks = { "1h" = "3600s", "5m" = "300s" }
    }
    "availability-slow" = {
      slo_id    = google_monitoring_slo.app_availability.slo_id
      slo_name  = "availability"
      severity  = "WARNING"
      burn_rate = 6
      lookbacks = { "6h" = "21600s", "30m" = "1800s" }
    }
    "latency-fast" = {
      slo_id    = google_monitoring_slo.app_latency.slo_id
      slo_name  = "request latency"
      severity  = "CRITICAL"
      burn_rate = 14.4
      lookbacks = { "1h" = "3600s", "5m" = "300s" }
    }
    "latency-slow" = {
      slo_id    = google_monitoring_slo.app_latency.slo_id
      slo_name  = "request latency"
      severity  = "WARNING"
      burn_rate = 6
      lookbacks = { "6h" = "21600s", "30m" = "1800s" }
    }
  }
}

resource "google_monitoring_custom_service" "app" {
  project      = var.project_id
  service_id   = "craftedsignal-${var.environment}"
  display_name = "CraftedSignal App (${var.environment})"
}

resource "google_monitoring_slo" "app_availability" {
  project             = var.project_id
  service             = google_monitoring_custom_service.app.service_id
  slo_id              = "availability"
  display_name        = "CraftedSignal request availability (${var.environment})"
  goal                = 0.999
  rolling_period_days = 30

  request_based_sli {
    good_total_ratio {
      good_service_filter  = "${local.app_request_count_filter} AND metric.labels.response_code_class!=\"500\""
      total_service_filter = local.app_request_count_filter
    }
  }
}

resource "google_monitoring_slo" "app_latency" {
  project             = var.project_id
  service             = google_monitoring_custom_service.app.service_id
  slo_id              = "request-latency"
  display_name        = "CraftedSignal request latency (${var.environment})"
  goal                = 0.95
  rolling_period_days = 30

  request_based_sli {
    distribution_cut {
      distribution_filter = local.app_latency_filter

      range {
        min = 0
        max = 1000
      }
    }
  }
}

resource "google_monitoring_alert_policy" "app_slo_burn_rate" {
  for_each = local.app_slo_burn_alerts

  project      = var.project_id
  display_name = "CraftedSignal ${each.value.slo_name} SLO ${each.key} burn (${var.environment})"
  severity     = each.value.severity
  combiner     = "AND"

  dynamic "conditions" {
    for_each = each.value.lookbacks

    content {
      display_name = "${conditions.key} burn rate > ${each.value.burn_rate}"

      condition_threshold {
        filter          = "select_slo_burn_rate(\"projects/${var.project_id}/services/${google_monitoring_custom_service.app.service_id}/serviceLevelObjectives/${each.value.slo_id}\", \"${conditions.value}\")"
        duration        = "0s"
        comparison      = "COMPARISON_GT"
        threshold_value = each.value.burn_rate
      }
    }
  }

  notification_channels = each.value.severity == "CRITICAL" ? local.critical_alert_channels : (length(var.notification_channels) > 0 ? var.notification_channels : [google_monitoring_notification_channel.slack.name])

  alert_strategy {
    notification_prompts = ["OPENED"]
    auto_close           = "3600s"
  }

  documentation {
    mime_type = "text/markdown"
    content   = <<-EOT
      The ${each.value.slo_name} SLO for CraftedSignal (${var.environment}) is
      burning its 30-day error budget faster than ${each.value.burn_rate}x in
      both configured lookback windows. Fast alerts use 1h and 5m windows;
      warning alerts use 6h and 30m windows.

      Availability and latency use the application load balancer requests.
      At least 95% of requests should complete within one second.
    EOT
  }
}