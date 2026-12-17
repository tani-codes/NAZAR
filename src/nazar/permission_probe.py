
import json
from pathlib import Path

import androguard
from androguard.core.apk import APK


# Project paths
PROJECT_ROOT = Path(__file__).resolve().parents[2]
APK_PATH = PROJECT_ROOT / "data" / "raw" / "F-Droid.apk"

OUTPUT_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "permission_probe.json"
)


def main():

    print("\n========== NAZAR PERMISSION PROBE ==========")

    # Check Androguard version
    print("\nAndroguard version:",
          getattr(androguard, "__version__", "Unknown"))

    # Load APK
    app = APK(str(APK_PATH))

    print("APK loaded:", app.get_app_name())

    # Methods we want to test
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

            # Convert sets and tuples into lists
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

    # Save results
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

    print("\n========== PROBE COMPLETED ==========")
    print("Results saved to:", OUTPUT_PATH)


if __name__ == "__main__":
    main()
