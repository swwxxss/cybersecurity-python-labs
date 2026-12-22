"""Багаторівнева система контролю доступу для варіанта 10."""

USERS = {
    "iot_specialist": {
        "role": "iot_security",
        "clearance": 3,
        "department": "IoT",
        "active": True,
    },
    "mobile_analyst": {
        "role": "mobile_security",
        "clearance": 3,
        "department": "Mobile",
        "active": True,
    },
    "web_developer": {
        "role": "web_developer",
        "clearance": 2,
        "department": "Web",
        "active": True,
    },
    "api_consumer": {
        "role": "api_user",
        "clearance": 2,
        "department": "Integration",
        "active": True,
    },
    "demo_account": {
        "role": "demonstration",
        "clearance": 1,
        "department": "Demo",
        "active": False,
    },
}
RESOURCES = [
    ("iot_firmware", 3),
    ("mobile_policies", 3),
    ("web_applications", 2),
    ("api_gateway", 2),
    ("device_certificates", 3),
    ("app_store", 1),
    ("vulnerability_database", 3),
    ("device_management", 3),
    ("integration_docs", 2),
    ("demo_content", 1),
]
SECURITY_LEVELS = ("Consumer", "Business", "Enterprise", "Critical Systems")
BLOCKED_USERS = {"demo_account", "compromised_device", "malicious_app"}


def check_access(
    username: str,
    resource_name: str,
    resource_level: int,
) -> tuple[bool, str]:
    """Return whether a user can access a resource and the decision reason."""
    if username not in USERS:
        return False, "User not found"
    if username in BLOCKED_USERS:
        return False, "User is blocked"
    if not USERS[username]["active"]:
        return False, "Account inactive"
    if USERS[username]["clearance"] < resource_level:
        return False, "Insufficient clearance"
    return True, "Sufficient clearance"


def print_access_report() -> None:
    """Print resource levels and access decisions for all users."""
    print("\nЗавдання 2. Рівні безпеки ресурсів")
    for resource_name, level in RESOURCES:
        print(f"{resource_name}: {SECURITY_LEVELS[level - 1]}")

    print("\nРезультати перевірки доступу")
    for username in USERS:
        for resource_name, level in RESOURCES:
            allowed, reason = check_access(username, resource_name, level)
            decision = "ALLOW" if allowed else f"DENY ({reason})"
            print(f"user={username} resource={resource_name} -> {decision}")
