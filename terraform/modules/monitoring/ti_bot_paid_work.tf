# Reuse existing telemetry; do not emit extra logs or use per-source labels.
# A counter counts matching events. Only a DISTRIBUTION can extract numeric
# token values from log entries (an INT64 value_extractor is not a sum).
locals {
  ti_bot_llm_usage_filter = <<-EOT
    resource.type="k8s_container"
    AND resource.labels.namespace_name="ti-bot"
    AND jsonPayload.msg="llm usage"
  EOT

  # Unknown/new stages and modes collapse to Logging's empty default label.
  # This bounds cardinality even if application metadata changes unexpectedly.
  ti_bot_llm_stage_pattern = "^(quality|extraction|assembly|rule_repair|grounding|grounding_repair|grounding_recheck|claim_evidence_grounding|merge_delta_grounding|merge_relevance|roundup_relevance)$"
  ti_bot_llm_mode_pattern  = "^(online|batch)$"
  ti_bot_llm_label_extractors = {
    stage = "REGEXP_EXTRACT(jsonPayload.stage, \"${local.ti_bot_llm_stage_pattern}\")"
    mode  = "REGEXP_EXTRACT(jsonPayload.mode, \"${local.ti_bot_llm_mode_pattern}\")"
  }

  ti_bot_retry_loop_filters = {
    retained           = <<-EOT
      (
        jsonPayload.msg="retaining ungrounded item for retry"
        OR jsonPayload.msg=~"^(merge|update merge|roundup|roundup merge|campaign merge) assessment unavailable; retaining source for retry$"
        OR jsonPayload.error=~"^(merge extraction|merge assessment|update merge assessment) unavailable; retaining source for retry:"
      )
    EOT
    repeated_grounding = <<-EOT
      jsonPayload.msg="retaining ungrounded item for retry"
      AND jsonPayload.attempt>1
    EOT
  }
}

resource "google_logging_metric" "ti_bot_llm_calls" {
  name        = "ti_bot_llm_calls_${var.environment}"
  project     = var.project_id
  description = "TI-bot provider usage log events by bounded stage/mode; includes requests without reported usage. Events are not deduplicated by usage_event_id."
  filter      = local.ti_bot_llm_usage_filter

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"

    labels {
      key         = "stage"
      value_type  = "STRING"
      description = "Enumerated pipeline stage; empty means unknown or unattributed."
    }
    labels {
      key         = "mode"
      value_type  = "STRING"
      description = "online or batch; empty means unknown."
    }
  }

  label_extractors = local.ti_bot_llm_label_extractors
}

resource "google_logging_metric" "ti_bot_llm_tokens" {
  for_each = toset(["input_tokens", "output_tokens", "thinking_tokens", "cached_tokens"])

  name        = "ti_bot_llm_${each.key}_${var.environment}"
  project     = var.project_id
  description = "Reported TI-bot ${each.key} distribution by stage/mode. Sum the distribution, not its sample count. Cached tokens are included in input tokens. No currency estimate."
  filter      = "${local.ti_bot_llm_usage_filter}\nAND jsonPayload.usage_present=true\nAND jsonPayload.${each.key}>=0"

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "DISTRIBUTION"
    unit        = "{token}"

    labels {
      key         = "stage"
      value_type  = "STRING"
      description = "Enumerated pipeline stage; empty means unknown or unattributed."
    }
    labels {
      key         = "mode"
      value_type  = "STRING"
      description = "online or batch; empty means unknown."
    }
  }

  value_extractor  = "EXTRACT(jsonPayload.${each.key})"
  label_extractors = local.ti_bot_llm_label_extractors

  bucket_options {
    exponential_buckets {
      num_finite_buckets = 16
      growth_factor      = 2
      scale              = 1
    }
  }
}

resource "google_logging_metric" "ti_bot_retry_loops" {
  for_each = local.ti_bot_retry_loop_filters

  name        = "ti_bot_retry_${each.key}_${var.environment}"
  project     = var.project_id
  description = "TI-bot ${each.key} retry outcome events. Aggregate loop symptom, not a unique-source or duplicate-request count."
  filter      = <<-EOT
    resource.type="k8s_container"
    AND resource.labels.namespace_name="ti-bot"
    AND (${each.value})
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Monitoring can reject an alert immediately after Logging creates its metric.
resource "time_sleep" "ti_bot_cost_metric_propagation" {
  depends_on = [google_logging_metric.ti_bot_llm_calls, google_logging_metric.ti_bot_retry_loops]

  create_duration = "120s"

  triggers = {
    calls = google_logging_metric.ti_bot_llm_calls.id
    loops = join(",", [for metric in google_logging_metric.ti_bot_retry_loops : metric.id])
  }
}
