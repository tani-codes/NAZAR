
import json
from pathlib import Path


# --------------------------------------------------
# 1. PERMISSION KNOWLEDGE BASE
# --------------------------------------------------

PERMISSION_DATABASE = {

    "android.permission.CAMERA": {
        "category": "Camera",
        "description": "Allows an application to access the device camera.",
        "capability": "Capture photos and videos.",
        "sensitivity": "High",
        "user_explanation": (
            "This application declares that it can access "
            "your camera. This does not prove that it has "
            "actually taken photos or videos."
        )
    },

    "android.permission.RECORD_AUDIO": {
        "category": "Microphone",
        "description": "Allows an application to record audio.",
        "capability": "Access the device microphone.",
        "sensitivity": "High",
        "user_explanation": (
            "This application declares that it can access "
            "your microphone. Actual recording has not "
            "been established by this permission alone."
        )
    },

    "android.permission.ACCESS_FINE_LOCATION": {
        "category": "Location",
        "description": "Allows access to precise device location.",
        "capability": "Determine the device's precise location.",
        "sensitivity": "High",
        "user_explanation": (
            "This application declares that it can request "
            "your precise location. This does not prove that "
            "your location was accessed."
        )
    },

    "android.permission.ACCESS_COARSE_LOCATION": {
        "category": "Location",
        "description": "Allows access to approximate device location.",
        "capability": "Determine approximate device location.",
        "sensitivity": "Medium",
        "user_explanation": (
            "This application declares that it can request "
            "your approximate location."
        )
    },

    "android.permission.READ_CONTACTS": {
        "category": "Contacts",
        "description": "Allows reading contacts stored on the device.",
        "capability": "Access contact information.",
        "sensitivity": "High",
        "user_explanation": (
            "This application declares that it can access "
            "your saved contacts."
        )
    },

    "android.permission.INTERNET": {
        "category": "Network",
        "description": "Allows applications to open network connections.",
        "capability": "Communicate with online services.",
        "sensitivity": "Low",
        "user_explanation": (
            "This application can connect to the internet "
            "and communicate with online services."
        )
    },

    "android.permission.ACCESS_NETWORK_STATE": {
        "category": "Network",
        "description": "Allows access to network connection information.",
        "capability": "Check network connectivity.",
        "sensitivity": "Low",
        "user_explanation": (
            "This application can check whether your device "
            "is connected to a network."
        )
    },

    "android.permission.ACCESS_WIFI_STATE": {
        "category": "Network",
        "description": "Allows access to Wi-Fi connection information.",
        "capability": "Inspect Wi-Fi connection state.",
        "sensitivity": "Low",
        "user_explanation": (
            "This application can access certain information "
            "about your Wi-Fi connection."
        )
    },

    "android.permission.READ_EXTERNAL_STORAGE": {
        "category": "Storage",
        "description": "Allows reading shared external storage.",
        "capability": "Read accessible shared files.",
        "sensitivity": "High",
        "user_explanation": (
            "This application declares access to shared "
            "storage. Actual access depends on Android "
            "version and storage restrictions."
        )
    },

    "android.permission.WRITE_EXTERNAL_STORAGE": {
        "category": "Storage",
        "description": "Allows writing to shared external storage.",
        "capability": "Write accessible shared files.",
        "sensitivity": "Medium",
        "user_explanation": (
            "This application declares that it may write "
            "to shared storage, subject to Android's "
            "version-specific restrictions."
        )
    },

    "android.permission.POST_NOTIFICATIONS": {
        "category": "Notifications",
        "description": "Allows an application to post notifications.",
        "capability": "Display notifications.",
        "sensitivity": "Low",
        "user_explanation": (
            "This application can request permission to "
            "send notifications to your device."
        )
    },

    "android.permission.REQUEST_INSTALL_PACKAGES": {
        "category": "Package Management",
        "description": "Allows an application to request installation of packages.",
        "capability": "Request installation of other applications.",
        "sensitivity": "High",
        "user_explanation": (
            "This application declares the ability to request "
            "installation of other applications. It does not "
            "mean installations happen without your knowledge."
        )
    },

    "android.permission.QUERY_ALL_PACKAGES": {
        "category": "Package Management",
        "description": "Allows visibility into installed applications.",
        "capability": "Query installed application packages.",
        "sensitivity": "High",
        "user_explanation": (
            "This application declares broad visibility into "
            "applications installed on your device."
        )
    },

    "android.permission.BLUETOOTH_SCAN": {
        "category": "Bluetooth",
        "description": "Allows scanning for nearby Bluetooth devices.",
        "capability": "Discover nearby Bluetooth devices.",
        "sensitivity": "Medium",
        "user_explanation": (
            "This application declares the ability to scan "
            "for nearby Bluetooth devices."
        )
    },

    "android.permission.BLUETOOTH_CONNECT": {
        "category": "Bluetooth",
        "description": "Allows connecting to paired Bluetooth devices.",
        "capability": "Connect to Bluetooth devices.",
        "sensitivity": "Medium",
        "user_explanation": (
            "This application declares the ability to connect "
            "to Bluetooth devices."
        )
    }
}


# --------------------------------------------------
# 2. ANALYSE DECLARED PERMISSIONS
# --------------------------------------------------

def analyze_permissions(inspection_data):

    permission_records = inspection_data["permissions"]["details"]

    analyzed_permissions = []

    for record in permission_records:

        permission = record["name"]

        information = PERMISSION_DATABASE.get(permission)

        if information:

            analyzed_permissions.append({
                "permission": permission,
                **information,
                "evidence": "Declared in AndroidManifest.xml",
                "usage_status": "Not established"
            })

        else:

            analyzed_permissions.append({
                "permission": permission,
                "category": record["category"],
                "description": "No detailed explanation available yet.",
                "capability": "Requires further investigation.",
                "sensitivity": "Unclassified",
                "user_explanation": (
                    "NAZAR detected this declared permission, "
                    "but has not yet classified it."
                ),
                "evidence": "Declared in AndroidManifest.xml",
                "usage_status": "Not established"
            })

    return {
        "total_permissions": len(analyzed_permissions),
        "classified_permissions": sum(
            item["sensitivity"] != "Unclassified"
            for item in analyzed_permissions
        ),
        "unclassified_permissions": sum(
            item["sensitivity"] == "Unclassified"
            for item in analyzed_permissions
        ),
        "permissions": analyzed_permissions
    }


# --------------------------------------------------
# 3. MAIN EXECUTION
# --------------------------------------------------

def main():

    project_root = Path(__file__).resolve().parents[2]

    input_path = (
        project_root
        / "data"
        / "processed"
        / "F-Droid_inspection.json"
    )

    output_path = (
        project_root
        / "data"
        / "processed"
        / "F-Droid_permission_analysis.json"
    )

    try:

        with open(input_path, "r", encoding="utf-8") as file:
            inspection_data = json.load(file)

        result = analyze_permissions(inspection_data)

        with open(output_path, "w", encoding="utf-8") as file:
            json.dump(result, file, indent=4, ensure_ascii=False)

        print("\nNAZAR Permission Analysis Complete!")

        print("Total permissions:", result["total_permissions"])
        print("Classified:", result["classified_permissions"])
        print("Unclassified:", result["unclassified_permissions"])

        print("\nResults saved to:", output_path)

    except FileNotFoundError as error:

        print("Required file not found:", error)

    except (KeyError, TypeError) as error:

        print("Invalid inspection data:", error)


if __name__ == "__main__":
    main()
