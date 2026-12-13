output "repository_url" {
  value = github_repository.converter.html_url
}
output "pages_url" {
  value = "https://craftedsignal.github.io/query-converter/"
}
output "reporting_enabled" {
  value = var.report_endpoint != "" && var.bot_site_key != ""
}
