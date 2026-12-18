
import json
from pathlib import Path
from datetime import datetime, timezone
from collections import defaultdict

from androguard.misc import AnalyzeAPK


PROJECT_ROOT = Path(__file__).resolve().parents[2]

APK_PATH = PROJECT_ROOT / "data" / "raw" / "F-Droid.apk"

OUTPUT_DIR = PROJECT_ROOT / "data" / "processed"
OUTPUT_PATH = OUTPUT_DIR / "F-Droid_sdk_analysis.json"


SDK_SIGNATURES = {
    "Firebase": ["Lcom/google/firebase/"],
    "Google Play Services": ["Lcom/google/android/gms/"],
    "OkHttp": ["Lokhttp3/"],
    "Retrofit": ["Lretrofit2/"],
    "Gson": ["Lcom/google/gson/"],
    "Glide": ["Lcom/bumptech/glide/"],
    "Facebook SDK": ["Lcom/facebook/"],
    "Sentry": ["Lio/sentry/"],
    "Kotlin Coroutines": ["Lkotlinx/coroutines/"],
    "AndroidX Room": ["Landroidx/room/"],
    "AndroidX WorkManager": ["Landroidx/work/"],
    "AppsFlyer": ["Lcom/appsflyer/"],
    "Adjust": ["Lcom/adjust/sdk/"],
}


def detect_sdks(apk_path):

    print("Parsing APK and DEX files...")

    apk, dex_objects, analysis = AnalyzeAPK(str(apk_path))

    detected = defaultdict(set)

    for dex in dex_objects:

        for class_def in dex.get_classes():

            class_name = class_def.get_name()

            for sdk_name, prefixes in SDK_SIGNATURES.items():

                if any(class_name.startswith(prefix) for prefix in prefixes):
                    detected[sdk_name].add(class_name)

    sdk_results = []

    for sdk_name, classes in sorted(detected.items()):

        sdk_results.append({
            "sdk_name": sdk_name,
            "detected_class_count": len(classes),
            "class_examples": sorted(classes)[:10],
        })

    return {
        "analysis": {
            "module": "Third-Party SDK Detector",
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        },
        "application": {
            "app_name": apk.get_app_name(),
            "package_name": apk.get_package(),
            "version": apk.get_androidversion_name(),
        },
        "summary": {
            "total_sdk_signatures_checked": len(SDK_SIGNATURES),
            "detected_sdk_count": len(sdk_results),
            "total_dex_files": len(dex_objects),
        },
        "detected_sdks": sdk_results,
        "note": (
            "Detection is based on known package signatures. "
            "Absence of a match does not prove that an SDK is absent. "
            "A detected package does not prove that the SDK is active."
        ),
    }


def main():

    if not APK_PATH.is_file():
        raise FileNotFoundError(f"APK not found: {APK_PATH}")

    result = detect_sdks(APK_PATH)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(result, file, indent=4, ensure_ascii=False)

    print("\n========== SDK DETECTION SUMMARY ==========")
    print("Application:", result["application"]["app_name"])
    print("DEX files:", result["summary"]["total_dex_files"])
    print("SDK signatures checked:",
          result["summary"]["total_sdk_signatures_checked"])
    print("SDKs detected:",
          result["summary"]["detected_sdk_count"])

    for sdk in result["detected_sdks"]:
        print(
            f"{sdk['sdk_name']}: "
            f"{sdk['detected_class_count']} classes"
        )

    print("\nAnalysis completed successfully!")
    print("Output saved to:", OUTPUT_PATH)


if __name__ == "__main__":
    main()
