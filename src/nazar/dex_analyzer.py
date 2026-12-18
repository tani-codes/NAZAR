
import json
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

from androguard.misc import AnalyzeAPK


PROJECT_ROOT = Path(__file__).resolve().parents[2]

APK_PATH = PROJECT_ROOT / "data" / "raw" / "F-Droid.apk"

OUTPUT_DIR = PROJECT_ROOT / "data" / "processed"
OUTPUT_PATH = OUTPUT_DIR / "F-Droid_dex_analysis.json"


SENSITIVE_API_CATEGORIES = {
    "location": [
        "Landroid/location/",
    ],
    "camera": [
        "Landroid/hardware/Camera",
        "Landroid/hardware/camera2/",
    ],
    "microphone_audio": [
        "Landroid/media/AudioRecord",
        "Landroid/media/MediaRecorder",
        "Landroid/media/MediaCodec",
    ],
    "network": [
        "Ljava/net/",
        "Ljavax/net/",
        "Lokhttp3/",
        "Lretrofit2/",
    ],
    "telephony": [
        "Landroid/telephony/",
    ],
    "contacts": [
        "Landroid/provider/ContactsContract",
    ],
    "storage_and_files": [
        "Ljava/io/File",
        "Ljava/io/FileInputStream",
        "Ljava/io/FileOutputStream",
        "Landroid/provider/MediaStore",
    ],
    "clipboard": [
        "Landroid/content/ClipboardManager",
    ],
}


def identify_category(class_name):

    for category, prefixes in SENSITIVE_API_CATEGORIES.items():

        if any(class_name.startswith(prefix) for prefix in prefixes):
            return category

    return None


def analyze_dex(apk_path):

    apk_path = Path(apk_path)

    if not apk_path.is_file():
        raise FileNotFoundError(f"APK not found: {apk_path}")

    print("Loading APK and analysing DEX files...")
    print("This may take a little time.")

    apk, dex_objects, analysis = AnalyzeAPK(str(apk_path))

    if not dex_objects:
        raise ValueError("No DEX files found in APK.")

    package_name = apk.get_package()
    package_descriptor = "L" + package_name.replace(".", "/") + "/"

    # Count classes and methods across all DEX files.
    total_classes = 0
    total_methods = 0

    dex_summary = []

    for index, dex in enumerate(dex_objects, start=1):

        classes = list(dex.get_classes())
        methods = list(dex.get_methods())

        total_classes += len(classes)
        total_methods += len(methods)

        dex_summary.append({
            "dex_number": index,
            "class_count": len(classes),
            "method_count": len(methods),
        })

    # Find sensitive Android and library API references.
    api_references = []

    print("Identifying sensitive API references...")

    for external_class in analysis.get_external_classes():

        class_name = external_class.name

        category = identify_category(class_name)

        if category is None:
            continue

        for method_analysis in external_class.get_methods():

            api_method = method_analysis.get_method()

            for caller_class, caller_method, offset in (
                method_analysis.get_xref_from()
            ):

                caller_class_name = caller_class.name

                # Keep calls originating from the app's own package.
                if not caller_class_name.startswith(package_descriptor):
                    continue

                api_references.append({
                    "category": category,
                    "api_class": class_name,
                    "api_method": api_method.name,
                    "called_from_class": caller_class_name,
                    "called_from_method": caller_method.name,
                    "offset": offset,
                })

    category_counts = Counter(
        item["category"] for item in api_references
    )

    unique_api_methods = {
        (item["api_class"], item["api_method"])
        for item in api_references
    }

    result = {
        "analysis": {
            "module": "DEX Code Analyzer",
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        },
        "application": {
            "package_name": package_name,
            "app_name": apk.get_app_name(),
            "version": apk.get_androidversion_name(),
        },
        "dex_summary": {
            "total_dex_files": len(dex_objects),
            "total_classes": total_classes,
            "total_methods": total_methods,
            "files": dex_summary,
        },
        "api_analysis": {
            "total_api_references": len(api_references),
            "unique_api_methods": len(unique_api_methods),
            "category_counts": dict(category_counts),
            "references": api_references,
        },
        "analysis_note": (
            "API references indicate static code references. "
            "They do not prove that the functionality was executed "
            "or that data was collected or transmitted."
        ),
    }

    return result


def save_results(result):

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(result, file, indent=4, ensure_ascii=False)

    return OUTPUT_PATH


def main():

    result = analyze_dex(APK_PATH)

    output_path = save_results(result)

    print("\n========== DEX ANALYSIS SUMMARY ==========")

    print("Application:", result["application"]["app_name"])

    print(
        "DEX files:",
        result["dex_summary"]["total_dex_files"]
    )

    print(
        "Total classes:",
        result["dex_summary"]["total_classes"]
    )

    print(
        "Total methods:",
        result["dex_summary"]["total_methods"]
    )

    print(
        "API references:",
        result["api_analysis"]["total_api_references"]
    )

    print(
        "Unique API methods:",
        result["api_analysis"]["unique_api_methods"]
    )

    print("\nSensitive API categories:")

    for category, count in sorted(
        result["api_analysis"]["category_counts"].items()
    ):
        print(f"{category}: {count}")

    print("\nAnalysis completed successfully!")
    print("Output saved to:", output_path)


if __name__ == "__main__":

    try:
        main()

    except Exception as error:
        print("\nDEX ANALYSIS FAILED:", error)
        raise
