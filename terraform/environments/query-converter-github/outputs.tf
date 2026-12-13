output "repository_url" {
  value = github_repository.converter.html_url
}
output "pages_url" {
  value = "https://convert.craftedsignal.io/"
}
output "reporting_enabled" {
  value = local.reporting_enabled
}
