
import hashlib
import json
from pathlib import Path

from androguard.core.apk import APK


# --------------------------------------------------
# 1. PROJECT PATHS
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]

APK_PATH = PROJECT_ROOT / "data" / "raw" / "F-Droid.apk"

OUTPUT_DIR = PROJECT_ROOT / "data" / "processed"


# --------------------------------------------------
# 2. PERMISSION CATEGORISATION
# --------------------------------------------------

def categorise_permission(permission):

    permission_name = permission.split(".")[-1]

    categories = {
        "Camera": ["CAMERA"],
        "Location": [
            "ACCESS_FINE_LOCATION",
            "ACCESS_COARSE_LOCATION",
            "ACCESS_BACKGROUND_LOCATION"
        ],
        "Microphone": ["RECORD_AUDIO"],
        "Contacts": [
            "READ_CONTACTS",
            "WRITE_CONTACTS",
            "GET_ACCOUNTS"
        ],
        "Storage": [
            "READ_EXTERNAL_STORAGE",
            "WRITE_EXTERNAL_STORAGE",
            "MANAGE_EXTERNAL_STORAGE"
        ],
        "Network": [
            "INTERNET",
            "ACCESS_NETWORK_STATE",
            "ACCESS_WIFI_STATE",
            "CHANGE_NETWORK_STATE",
            "CHANGE_WIFI_STATE"
        ],
        "Bluetooth": [
            "BLUETOOTH",
            "BLUETOOTH_ADMIN",
            "BLUETOOTH_SCAN",
            "BLUETOOTH_CONNECT",
            "BLUETOOTH_ADVERTISE"
        ],
        "SMS": [
            "SEND_SMS",
            "READ_SMS",
            "RECEIVE_SMS"
        ],
        "Phone": [
            "READ_PHONE_STATE",
            "CALL_PHONE"
        ],
        "Notifications": ["POST_NOTIFICATIONS"],
        "Package Management": [
            "REQUEST_INSTALL_PACKAGES",
            "REQUEST_DELETE_PACKAGES",
            "QUERY_ALL_PACKAGES"
        ],
        "Background Operations": [
            "WAKE_LOCK",
            "RECEIVE_BOOT_COMPLETED",
            "FOREGROUND_SERVICE"
        ]
    }

    for category, permission_list in categories.items():
        if permission_name in permission_list:
            return category

    if permission.startswith("org.fdroid.fdroid."):
        return "Application-Specific"

    return "Other"


# --------------------------------------------------
# 3. SHA-256 CALCULATION
# --------------------------------------------------

def calculate_sha256(file_path): #for digital fingerprint , used to verify and identify files

    sha256_hash = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(lambda: file.read(4096), b""):
            sha256_hash.update(chunk)

    return sha256_hash.hexdigest()


# --------------------------------------------------
# 4. APK INSPECTION
# --------------------------------------------------

def inspect_apk(apk_path):

    apk_path = Path(apk_path)

    if not apk_path.is_file():
        raise FileNotFoundError(
            f"APK file not found: {apk_path}"
        )

    print("\nNAZAR APK Inspector initialized!")
    print("Analysing:", apk_path.name)

    # Load APK
    app = APK(str(apk_path))

    # Extract metadata
    metadata = {
        "name": app.get_app_name(),
        "package": app.get_package(),
        "version_name": app.get_androidversion_name(),
        "version_code": app.get_androidversion_code()
    }

    # Calculate APK hash
    apk_hash = calculate_sha256(apk_path)

    # Extract declared permissions
    permissions = sorted(set(app.get_permissions()))

    # Categorise permissions
    permission_details = []

    for permission in permissions:

        permission_details.append({
            "name": permission,
            "category": categorise_permission(permission)
        })

    # Build structured result
    result = {
        "application": metadata,

        "apk": {
            "file_name": apk_path.name,
            "file_size_bytes": apk_path.stat().st_size,
            "sha256": apk_hash
        },

        "permissions": {
            "total_declared": len(permissions),
            "details": permission_details
        }
    }

    return result


# --------------------------------------------------
# 5. SAVE RESULTS AS JSON
# --------------------------------------------------

def save_results(result):

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    output_path = OUTPUT_DIR / "F-Droid_inspection.json"

    with open(output_path, "w", encoding="utf-8") as file:

        json.dump(
            result,
            file,
            indent=4,
            ensure_ascii=False
        )

    return output_path


# --------------------------------------------------
# 6. MAIN EXECUTION
# --------------------------------------------------

def main():

    try:

        result = inspect_apk(APK_PATH)

        output_path = save_results(result)

        print("\n========== APK INSPECTION RESULT ==========")

        print(json.dumps(result, indent=4, ensure_ascii=False))

        print("\nInspection completed successfully!")
        print("Results saved to:", output_path)

    except FileNotFoundError as error:

        print("\nFILE ERROR:", error)

    except Exception as error:

        print("\nAPK INSPECTION FAILED:", error)


if __name__ == "__main__":
    main()
