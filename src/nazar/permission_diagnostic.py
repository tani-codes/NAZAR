
import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

JSON_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "android_permissions.json"
)

with open(JSON_PATH, "r", encoding="utf-8") as file:
    data = json.load(file)

permissions = data["permissions"]

total = len(permissions)

print("\n========== PERMISSION DATA QUALITY ==========")

print("Total permissions:", total)

for field in [
    "label",
    "description",
    "permission_group",
    "protection_level",
    "permission_flags",
    "feature_flag",
    "background_permission"
]:
    populated = sum(
        1 for permission in permissions
        if permission.get(field) is not None
    )

    print(
        f"{field}: {populated}/{total} populated "
        f"({populated / total * 100:.1f}%)"
    )

names = [permission["name"] for permission in permissions]

print("\nDuplicate names:", len(names) - len(set(names)))

print("\n========== LABEL INVESTIGATION ==========")

for permission in permissions:
    if permission["name"] == "android.permission.ACCEPT_HANDOVER":
        print(json.dumps(permission, indent=4))
        break

print("\n========== F-DROID PERMISSION CHECK ==========")

fdroid_permissions = [
    "android.permission.CAMERA",
    "android.permission.INTERNET",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.ACCESS_LOCAL_NETWORK"
]

catalogue = set(names)

for name in fdroid_permissions:
    print(
        f"{name}:",
        "FOUND" if name in catalogue else "NOT FOUND"
    )
