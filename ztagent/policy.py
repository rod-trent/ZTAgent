"""Charter thresholds for the read-only assessor.

Auto is for expired exceptions and cold paths. A path is cold when it is at
least COLD_DAYS old and has not been used in COLD_DAYS. A grant created this
week is drift, even when nobody has used it yet, and it stays on approve.
"""

from __future__ import annotations

COLD_DAYS = 90
OWNER_GRACE_DAYS = 14
SECRET_MAX_DAYS = 90
DRIFT_DAYS = 7
LIVE_USE_DAYS = 7

# Read-all mail and files are broad because an agent can copy them out.
# Selected scopes are not in this set and do not match the ".All" suffix.
BROAD_PERMISSIONS = frozenset(
    {
        "Files.ReadWrite.All",
        "Files.Read.All",
        "Mail.ReadWrite",
        "Mail.Read",
        "Mail.Send",
        "Directory.ReadWrite.All",
        "RoleManagement.ReadWrite.Directory",
        "Application.ReadWrite.All",
        "Sites.ReadWrite.All",
        "Sites.FullControl.All",
        "Chat.ReadWrite.All",
        "User.ReadWrite.All",
        "Group.ReadWrite.All",
        "Policy.ReadWrite.ConditionalAccess",
    }
)

PRIVILEGED_ROLES = frozenset(
    {
        "Global Administrator",
        "Privileged Role Administrator",
        "Privileged Authentication Administrator",
        "Exchange Administrator",
        "SharePoint Administrator",
        "Application Administrator",
        "Cloud Application Administrator",
        "User Administrator",
    }
)


def is_broad(permission: str) -> bool:
    return permission in BROAD_PERMISSIONS or permission.endswith(".All")


def is_privileged(permission: str) -> bool:
    return permission in PRIVILEGED_ROLES


def is_cold(
    last_used_days: int | None,
    created_days_ago: int,
    *,
    cold_days: int = COLD_DAYS,
) -> bool:
    """True when the path is old enough to treat non-use as abandonment."""

    if created_days_ago < cold_days:
        return False
    return last_used_days is None or last_used_days >= cold_days
