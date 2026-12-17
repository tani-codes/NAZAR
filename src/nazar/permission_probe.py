
import json
from pathlib import Path

import androguard
from androguard.core.apk import APK


# --------------------------------------------------
# 1. PROJECT PATHS
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]

APK_PATH = PROJECT_ROOT / "data" / "raw" / "F-Droid.apk"

OUTPUT_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "permission_probe.json"
)


# --------------------------------------------------
# 2. INSPECT AOSP DATA STRUCTURE
# --------------------------------------------------


def inspect_aosp_structure(app):

    print("\n========== AOSP STRUCTURE DIAGNOSTIC ==========")

    details = app.get_requested_aosp_permissions_details()

    print("\nTYPE:", type(details))

    print("\nTOTAL AOSP ENTRIES:", len(details))

    if isinstance(details, dict):

        print("\nFIRST PERMISSION NAME:")
        first_key = next(iter(details), None)
        print(first_key)

        print("\nFIRST ENTRY:")
        print(repr(details[first_key]) if first_key else "EMPTY")

        if first_key:

            print("\nENTRY TYPE:", type(details[first_key]))

            if isinstance(details[first_key], dict):
                print("\nKEYS:", list(details[first_key].keys()))

    else:
        print("\nUnexpected structure:", repr(details)[:1000])



# --------------------------------------------------
# 3. PROBE ANDROGUARD METHODS
# --------------------------------------------------

def inspect_permission_methods(app):

    print("\n========== ANDROGUARD PERMISSION PROBE ==========")

    methods = [
        "get_permissions",
        "get_requested_aosp_permissions",
        "get_requested_aosp_permissions_details",
        "get_requested_third_party_permissions",
        "get_details_permissions",
        "get_declared_permissions",
        "get_declared_permissions_details"
    ]

    results = {}

    for method_name in methods:

        print(f"\nChecking: {method_name}")

        method = getattr(app, method_name, None)

        if method is None:

            results[method_name] = "Not available"

            print("Not available in this Androguard version.")

            continue

        try:

            value = method()

            if isinstance(value, (set, tuple)):
                value = list(value)

            results[method_name] = value

            if isinstance(value, (list, dict)):
                print("Entries found:", len(value))

            else:
                print("Result:", value)

        except Exception as error:

            results[method_name] = f"Error: {error}"

            print("Could not retrieve:", error)

    return results


# --------------------------------------------------
# 4. SAVE RESULTS
# --------------------------------------------------

def save_results(results):

    OUTPUT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        OUTPUT_PATH,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            results,
            file,
            indent=4,
            ensure_ascii=False,
            default=str
        )

    print("\nResults saved to:", OUTPUT_PATH)


# --------------------------------------------------
# 5. MAIN EXECUTION
# --------------------------------------------------

def main():

    print("\n========== NAZAR PERMISSION PROBE ==========")

    print(
        "\nAndroguard version:",
        getattr(androguard, "__version__", "Unknown")
    )

    if not APK_PATH.is_file():

        raise FileNotFoundError(
            f"APK file not found: {APK_PATH}"
        )

    app = APK(str(APK_PATH))

    print("\nAPK loaded:", app.get_app_name())

    # Inspect the actual AOSP data structure.
    inspect_aosp_structure(app)

    # Probe all permission methods.
    results = inspect_permission_methods(app)

    # Save complete results.
    save_results(results)

    print("\n========== PROBE COMPLETED ==========")


if __name__ == "__main__":
    main()
