
import json
import hashlib
import xml.etree.ElementTree as ET

from pathlib import Path
from datetime import datetime, timezone

from androguard.core.apk import APK


# ==================================================
# 1. PROJECT CONFIGURATION
# ==================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

APK_PATH = PROJECT_ROOT / "data" / "raw" / "F-Droid.apk"

OUTPUT_DIR = PROJECT_ROOT / "data" / "processed"

OUTPUT_PATH = OUTPUT_DIR / "F-Droid_structure_analysis.json"

ANDROID_NAMESPACE = (
    "{http://schemas.android.com/apk/res/android}"
)

COMPONENT_TYPES = {
    "activity": "activities",
    "activity-alias": "activity_aliases",
    "service": "services",
    "receiver": "broadcast_receivers",
    "provider": "content_providers",
}


# ==================================================
# 2. FILE HASHING
# ==================================================

def calculate_sha256(file_path):

    sha256_hash = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(lambda: file.read(4096), b""):
            sha256_hash.update(chunk)

    return sha256_hash.hexdigest()


# ==================================================
# 3. ANDROID ATTRIBUTE EXTRACTION
# ==================================================

def get_android_attribute(element, attribute):

    return element.get(ANDROID_NAMESPACE + attribute)


# ==================================================
# 4. COMPONENT EXTRACTION
# ==================================================

def extract_component(element):

    intent_filters = element.findall("intent-filter")

    exported_value = get_android_attribute(
        element, "exported"
    )

    if exported_value == "true":
        exported_declared = True

    elif exported_value == "false":
        exported_declared = False

    else:
        exported_declared = None

    return {
        "name": get_android_attribute(element, "name"),

        "exported_declared": exported_declared,

        "permission": get_android_attribute(
            element, "permission"
        ),

        "enabled": get_android_attribute(
            element, "enabled"
        ),

        "process": get_android_attribute(
            element, "process"
        ),

        "intent_filter_count": len(intent_filters),
    }


# ==================================================
# 5. APK STRUCTURE ANALYSIS
# ==================================================

def analyze_apk_structure(apk_path):

    apk_path = Path(apk_path)

    if not apk_path.is_file():

        raise FileNotFoundError(
            f"APK not found: {apk_path}"
        )

    print("\nNAZAR APK Structure Analyzer initialized!")
    print("Analysing:", apk_path.name)

    # Load APK
    app = APK(str(apk_path))

    # Extract Android manifest
    manifest = app.get_android_manifest_xml()

    if manifest is None:

        raise ValueError(
            "Unable to retrieve AndroidManifest.xml from APK."
        )

    # Convert manifest into standard XML ElementTree
    manifest_bytes = ET.tostring(
        manifest,
        encoding="utf-8"
    )

    root = ET.fromstring(manifest_bytes)

    application = root.find("application")

    if application is None:

        raise ValueError(
            "Application element not found in manifest."
        )

    # Application metadata
    application_metadata = {
        "app_name": app.get_app_name(),
        "package_name": app.get_package(),
        "version_name": app.get_androidversion_name(),
        "version_code": app.get_androidversion_code(),
    }

    # Extract application components
    components = {
        category: []
        for category in COMPONENT_TYPES.values()
    }

    for xml_tag, category in COMPONENT_TYPES.items():

        for element in application.findall(xml_tag):

            component = extract_component(element)

            if component["name"]:
                components[category].append(component)

    # Component counts
    component_counts = {
        category: len(items)
        for category, items in components.items()
    }

    total_components = sum(component_counts.values())

    # Exported components explicitly declared
    exported_components = []

    for category, items in components.items():

        for component in items:

            if component["exported_declared"] is True:

                exported_components.append({
                    "type": category,
                    "name": component["name"],
                })

    # APK information
    apk_metadata = {
        "file_name": apk_path.name,
        "file_size_bytes": apk_path.stat().st_size,
        "sha256": calculate_sha256(apk_path),
    }

    result = {
        "analysis": {
            "module": "APK Structure Analyzer",
            "analyzed_at": datetime.now(
                timezone.utc
            ).isoformat(),
        },

        "application": application_metadata,

        "apk": apk_metadata,

        "component_summary": {
            "total_components": total_components,
            "component_counts": component_counts,
            "explicitly_exported_count": len(
                exported_components
            ),
        },

        "components": components,

        "explicitly_exported_components": exported_components,
    }

    return result


# ==================================================
# 6. SAVE RESULTS
# ==================================================

def save_results(result):

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        OUTPUT_PATH,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            result,
            file,
            indent=4,
            ensure_ascii=False
        )

    return OUTPUT_PATH


# ==================================================
# 7. MAIN EXECUTION
# ==================================================

def main():

    result = analyze_apk_structure(APK_PATH)

    output_path = save_results(result)

    print("\n========== APK STRUCTURE SUMMARY ==========")

    print(
        "Application:",
        result["application"]["app_name"]
    )

    print(
        "Package:",
        result["application"]["package_name"]
    )

    print(
        "Total components:",
        result["component_summary"]["total_components"]
    )

    print("\nComponent breakdown:")

    for category, count in (
        result["component_summary"]["component_counts"].items()
    ):

        print(f"{category}: {count}")

    print(
        "\nExplicitly exported components:",
        result["component_summary"]["explicitly_exported_count"]
    )

    print("\nAnalysis completed successfully!")

    print("Output saved to:", output_path)


if __name__ == "__main__":

    try:
        main()

    except Exception as error:

        print("\nSTRUCTURE ANALYSIS FAILED:", error)

        raise
