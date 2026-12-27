from enum import Enum


class Role(str, Enum):
    SUPER_ADMIN = "super_admin"
    TENANT_ADMIN = "tenant_admin"
    SECURITY_ANALYST = "security_analyst"
    AI_OPERATOR = "ai_operator"
    AUDITOR = "auditor"
    VIEWER = "viewer"


ALL_PERMISSIONS = [
    "dashboard.read",
    "requests.read",
    "requests.inspect",
    "policies.read",
    "policies.create",
    "policies.update",
    "policies.activate",
    "threats.investigate",
    "agents.read",
    "agents.configure",
    "tools.approve",
    "tools.execute",
    "audit.read",
    "users.manage",
    "integrations.manage",
    "tenant.manage",
]

ROLE_PERMISSIONS: dict[str, set[str]] = {
    Role.SUPER_ADMIN.value: set(ALL_PERMISSIONS),
    Role.TENANT_ADMIN.value: {
        "dashboard.read",
        "requests.read",
        "requests.inspect",
        "policies.read",
        "policies.create",
        "policies.update",
        "policies.activate",
        "threats.investigate",
        "agents.read",
        "agents.configure",
        "tools.approve",
        "tools.execute",
        "audit.read",
        "users.manage",
        "integrations.manage",
        "tenant.manage",
    },
    Role.SECURITY_ANALYST.value: {
        "dashboard.read",
        "requests.read",
        "requests.inspect",
        "policies.read",
        "policies.create",
        "policies.update",
        "threats.investigate",
        "agents.read",
        "tools.approve",
        "audit.read",
    },
    Role.AI_OPERATOR.value: {
        "dashboard.read",
        "requests.read",
        "requests.inspect",
        "policies.read",
        "agents.read",
        "agents.configure",
        "tools.execute",
        "integrations.manage",
    },
    Role.AUDITOR.value: {
        "dashboard.read",
        "requests.read",
        "requests.inspect",
        "policies.read",
        "threats.investigate",
        "agents.read",
        "audit.read",
    },
    Role.VIEWER.value: {
        "dashboard.read",
        "requests.read",
        "policies.read",
        "agents.read",
    },
}


def permissions_for_role(role: str) -> list[str]:
    return sorted(ROLE_PERMISSIONS.get(role, set()))


def has_permission(role: str, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, set())
