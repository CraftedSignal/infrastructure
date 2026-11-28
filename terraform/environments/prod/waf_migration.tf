# Preserve the live app policy and both client-visible reCAPTCHA keys while
# moving their ownership into the host-aware shared module.
moved {
  from = module.platform.google_compute_security_policy.app[0]
  to   = module.shared_waf.google_compute_security_policy.shared
}

moved {
  from = module.platform.google_recaptcha_enterprise_key.app[0]
  to   = module.shared_waf.google_recaptcha_enterprise_key.app
}

moved {
  from = module.feed_notifier.google_recaptcha_enterprise_key.notifier[0]
  to   = module.shared_waf.google_recaptcha_enterprise_key.notifier
}

# The production migration completed on 2026-10-19. The feed and reporting
# modules now rely exclusively on this shared policy; their legacy policies
# were detached, validated, and removed.
