# Retire the worker without deleting its historical incident records. Forget
# every counted bucket instance, including installations that used a custom
# bucket name. Existing bucket lifecycle expiry remains in effect; do not
# replace this with a destroy operation or an empty bucket resource.
removed {
  from = google_storage_bucket.resolver_incidents

  lifecycle {
    destroy = false
  }
}
