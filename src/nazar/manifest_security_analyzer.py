
import json
import xml.etree.ElementTree as ET

from pathlib import Path
from datetime import datetime, timezone

from androguard.core.apk import APK


PROJECT_ROOT = Path(__file__).resolve().parents[2]

APK_PATH = PROJECT_ROOT / "data" / "raw" / "F-Droid.apk"

OUTPUT_DIR = PROJECT_ROOT / "data" / "processed"
OUTPUT_PATH = OUTPUT_DIR / "F-Droid_manifest_security.json"

ANDROID_NAMESPACE = "{http://schemas.android.com/apk/res/android}"

COMPONENT_TYPES = {
    "activity": "activities",
    "activity-alias": "activity_aliases",
    "service": "services",
    "receiver": "broadcast_receivers",
    "provider": "content_providers",
}

APPLICATION_SECURITY_ATTRIBUTES = [
    "debuggable",
    "allowBackup",
    "usesCleartextTraffic",
    "networkSecurityConfig",
    "permission",
    "requestLegacyExternalStorage",
    "fullBackupContent",
    "dataExtractionRules",
]


def get_android_attribute(element, attribute):
    return element.get(ANDROID_NAMESPACE + attribute)


def extract_intent_filters(component):
    filters = []

    for intent_filter in component.findall("intent-filter"):
        actions = [
            get_android_attribute(item, "name")
            for item in intent_filter.findall("action")
        ]

        categories = [
            get_android_attribute(item, "name")
            for item in intent_filter.findall("category")
        ]

        data_elements = []

        for data in intent_filter.findall("data"):
            data_elements.append({
                "scheme": get_android_attribute(data, "scheme"),
                "host": get_android_attribute(data, "host"),
                "port": get_android_attribute(data, "port"),
                "path": get_android_attribute(data, "path"),
                "mime_type": get_android_attribute(data, "mimeType"),
            })

        filters.append({
            "actions": actions,
            "categories": categories,
            "data": data_elements,
        })

    return filters


def extract_component_security(element, application_permission):

    exported_value = get_android_attribute(element, "exported")

    if exported_value == "true":
        exported_status = "explicitly_exported"
    elif exported_value == "false":
        exported_status = "explicitly_not_exported"
    else:
        exported_status = "not_specified"

    component_permission = get_android_attribute(
        element, "permission"
    )

    effective_declared_permission = (
        component_permission or application_permission
    )

    return {
        "name": get_android_attribute(element, "name"),
        "exported_declared": exported_value,
        "exported_status": exported_status,
        "permission": component_permission,
        "application_permission": application_permission,
        "effective_declared_permission": effective_declared_permission,
        "enabled": get_android_attribute(element, "enabled"),
        "intent_filters": extract_intent_filters(element),
    }


def analyze_manifest_security(apk_path):

    apk_path = Path(apk_path)

    if not apk_path.is_file():
        raise FileNotFoundError(f"APK not found: {apk_path}")

    print("Loading APK manifest...")

    app = APK(str(apk_path))

    manifest = app.get_android_manifest_xml()

    if manifest is None:
        raise ValueError("Unable to extract AndroidManifest.xml")

    manifest_bytes = ET.tostring(manifest, encoding="utf-8")
    root = ET.fromstring(manifest_bytes)

    application = root.find("application")

    if application is None:
        raise ValueError("Application element not found")

    # Application-level security configuration
    application_security = {}

    for attribute in APPLICATION_SECURITY_ATTRIBUTES:
        application_security[attribute] = get_android_attribute(
            application, attribute
        )

    # Android SDK configuration
    uses_sdk = root.find("uses-sdk")

    sdk_configuration = {
        "min_sdk_version": (
            get_android_attribute(uses_sdk, "minSdkVersion")
            if uses_sdk is not None else None
        ),
        "target_sdk_version": (
            get_android_attribute(uses_sdk, "targetSdkVersion")
            if uses_sdk is not None else None
        ),
        "max_sdk_version": (
            get_android_attribute(uses_sdk, "maxSdkVersion")
            if uses_sdk is not None else None
        ),
    }

    application_permission = get_android_attribute(
        application, "permission"
    )

    # Component-level security information
    components = {
        category: []
        for category in COMPONENT_TYPES.values()
    }

    for xml_tag, category in COMPONENT_TYPES.items():

        for element in application.findall(xml_tag):

            component = extract_component_security(
                element,
                application_permission
            )

            if component["name"]:
                components[category].append(component)

    component_summary = {
        category: len(items)
        for category, items in components.items()
    }

    all_components = [
        component
        for items in components.values()
        for component in items
    ]

    explicitly_exported = [
        component
        for component in all_components
        if component["exported_status"] == "explicitly_exported"
    ]

    exported_without_declared_permission = [
        component
        for component in explicitly_exported
        if not component["effective_declared_permission"]
    ]

    not_specified = [
        component
        for component in all_components
        if component["exported_status"] == "not_specified"
    ]

    result = {
        "analysis": {
            "module": "Manifest Security Analyzer",
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        },
        "application": {
            "name": app.get_app_name(),
            "package": app.get_package(),
            "version": app.get_androidversion_name(),
            "version_code": app.get_androidversion_code(),
        },
        "sdk_configuration": sdk_configuration,
        "application_security_configuration": application_security,
        "component_summary": {
            "total_components": len(all_components),
            "component_counts": component_summary,
            "explicitly_exported": len(explicitly_exported),
            "exported_without_declared_permission": len(
                exported_without_declared_permission
            ),
            "exported_status_not_specified": len(not_specified),
        },
        "components": components,
        "exported_without_declared_permission_details": (
            exported_without_declared_permission
        ),
    }

    return result


def save_results(result):

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(result, file, indent=4, ensure_ascii=False)

    return OUTPUT_PATH


def main():

    result = analyze_manifest_security(APK_PATH)

    output_path = save_results(result)

    summary = result["component_summary"]

    print("\n========== MANIFEST SECURITY SUMMARY ==========")

    print("Application:", result["application"]["name"])
    print("Total components:", summary["total_components"])

    print(
        "Explicitly exported:",
        summary["explicitly_exported"]
    )

    print(
        "Exported without declared permission:",
        summary["exported_without_declared_permission"]
    )

    print(
        "Export status not specified:",
        summary["exported_status_not_specified"]
    )

    print("\nApplication Security Configuration:")

    for key, value in result[
        "application_security_configuration"
    ].items():
        print(f"{key}: {value}")

    print("\nTarget SDK:", result["sdk_configuration"]["target_sdk_version"])

    print("\nAnalysis completed successfully!")
    print("Output saved to:", output_path)


if __name__ == "__main__":

    try:
        main()

    except Exception as error:
        print("\nMANIFEST SECURITY ANALYSIS FAILED:", error)
        raise
