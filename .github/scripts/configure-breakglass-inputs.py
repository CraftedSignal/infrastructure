#!/usr/bin/env python3
"""Validate the same explicit emergency-access inputs for shared apply and drift."""
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

if len(sys.argv) != 2 or sys.argv[1] not in {"shared", "prod"}:
    sys.exit("::error::Breakglass input configuration requires a shared or prod scope")

# Emergency organization controls belong exclusively to the shared root.
if sys.argv[1] == "prod":
    sys.exit(0)

try:
    users = json.loads(os.environ.get("BREAKGLASS_USER_EMAILS", ""))
    if not isinstance(users, list):
        raise ValueError("expected a list")
    if any(not isinstance(user, str) or not re.fullmatch(
        r"(breakglass|emergency)([.-][a-z0-9][a-z0-9._-]*)?@craftedsignal[.]io", user
    ) for user in users):
        raise ValueError("expected dedicated human accounts")
    if len(users) > 1:
        raise ValueError("expected zero or one emergency account")
except (ValueError, TypeError):
    sys.exit("::error::BREAKGLASS_USER_EMAILS must be an explicit JSON list: [] while inactive, or exactly one dedicated lowercase breakglass/emergency account email at craftedsignal.io; refusing emergency-access defaults")

alert = os.environ.get("BREAKGLASS_ALERT_EMAIL", "")
valid_email = re.fullmatch(
    r"[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:[.][A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+", alert
)
if (users and not alert) or (alert and not valid_email) or alert.lower() in users:
    sys.exit("::error::BREAKGLASS_ALERT_EMAIL must be a valid separate notification email when emergency accounts are configured")

bootstrap = os.environ.get("BREAKGLASS_BOOTSTRAP_EXPIRES_AT", "")
if bootstrap:
    try:
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", bootstrap):
            raise ValueError("invalid timestamp format")
        expiry = datetime.strptime(bootstrap, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if expiry > datetime.now(timezone.utc) + timedelta(hours=1):
            raise ValueError("bootstrap window exceeds one hour")
    except ValueError:
        sys.exit("::error::BREAKGLASS_BOOTSTRAP_EXPIRES_AT must be empty or a valid UTC timestamp no more than one hour ahead")

# Validate everything first. These values never belong in job output or artifacts.
with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as environment:
    environment.write("TF_VAR_breakglass_user_emails=" + json.dumps(users, separators=(",", ":")) + "\n")
    environment.write("TF_VAR_breakglass_alert_email=" + alert + "\n")
    environment.write("TF_VAR_breakglass_bootstrap_expires_at=" + bootstrap + "\n")
