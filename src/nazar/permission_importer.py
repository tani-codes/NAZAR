
import json
from pathlib import Path

import androguard
from androguard.core.apk import APK
from psycopg.types.json import Jsonb

from nazar.apk_inspector import inspect_apk
from nazar.database import get_connection


# --------------------------------------------------
# 1. PROJECT PATHS
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]

APK_PATH = PROJECT_ROOT / "data" / "raw" / "F-Droid.apk"


# --------------------------------------------------
# 2. PERMISSION METADATA EXTRACTION
# --------------------------------------------------

def get_permission_metadata(app):
    """Extract and classify permissions using Androguard."""

    all_permissions = set(app.get_permissions())

    # Both detailed methods return dictionaries keyed by permission name.
    aosp_map = app.get_requested_aosp_permissions_details()

    declared_map = app.get_declared_permissions_details()

    third_party = set(
        app.get_requested_third_party_permissions()
    )

    declared_permissions = set(
        app.get_declared_permissions()
    )

    results = []

    for permission in sorted(all_permissions):

        metadata = {}

        if permission in aosp_map:

            metadata = aosp_map[permission]

            permission_type = "aosp"
            source = "Androguard AOSP reference"

        elif permission in declared_permissions:

            metadata = declared_map.get(permission, {})

            permission_type = "app_defined"
            source = "APK manifest"

        elif permission in third_party:

            permission_type = "third_party"
            source = "Androguard third-party classification"

        else:

            permission_type = "unknown"
            source = "APK manifest"

        results.append({

            "name": permission,

            "permission_type": permission_type,

            "description": metadata.get("description"),

            "label": metadata.get("label"),

            "protection_level": metadata.get("protectionLevel"),

            "permission_group": metadata.get("permissionGroup"),

            "source": source,

            "raw_metadata": {
                "androguard_metadata": metadata,
                "classification": permission_type
            }
        })

    return results


# --------------------------------------------------
# 3. DATABASE IMPORT
# --------------------------------------------------

def save_application(result, permission_data):

    application = result["application"]
    apk = result["apk"]

    version_code = application["version_code"]

    try:
        version_code = (
            int(version_code)
            if version_code is not None
            else None
        )

    except (ValueError, TypeError):
        version_code = None

    with get_connection() as connection:

        with connection.cursor() as cursor:

            # --------------------------------------
            # A. INSERT / UPDATE APPLICATION
            # --------------------------------------

            cursor.execute(
                """
                INSERT INTO applications
                    (package_name, app_name)

                VALUES (%s, %s)

                ON CONFLICT (package_name)
                DO UPDATE SET
                    app_name = EXCLUDED.app_name

                RETURNING application_id;
                """,
                (
                    application["package"],
                    application["name"]
                )
            )

            application_id = cursor.fetchone()[0]

            # --------------------------------------
            # B. INSERT / UPDATE APK VERSION
            # --------------------------------------

            cursor.execute(
                """
                INSERT INTO app_versions
                    (
                        application_id,
                        version_name,
                        version_code,
                        sha256
                    )

                VALUES (%s, %s, %s, %s)

                ON CONFLICT (sha256)
                DO UPDATE SET
                    application_id = EXCLUDED.application_id,
                    version_name = EXCLUDED.version_name,
                    version_code = EXCLUDED.version_code

                RETURNING version_id;
                """,
                (
                    application_id,
                    application["version_name"],
                    version_code,
                    apk["sha256"]
                )
            )

            version_id = cursor.fetchone()[0]

            # --------------------------------------
            # C. INSERT / UPDATE PERMISSION CATALOGUE
            # --------------------------------------

            for item in permission_data:

                verification_status = (
                    "source-provided"
                    if item["permission_type"] == "aosp"
                    else "unverified"
                )

                cursor.execute(
                    """
                    INSERT INTO permissions
                    (
                        permission_name,
                        description,
                        protection_level,
                        source,
                        permission_type,
                        permission_group,
                        label,
                        source_version,
                        raw_metadata,
                        verification_status
                    )

                    VALUES
                    (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)

                    ON CONFLICT (permission_name)
                    DO UPDATE SET

                        description = COALESCE(
                            EXCLUDED.description,
                            permissions.description
                        ),

                        protection_level = COALESCE(
                            EXCLUDED.protection_level,
                            permissions.protection_level
                        ),

                        permission_group = COALESCE(
                            EXCLUDED.permission_group,
                            permissions.permission_group
                        ),

                        label = COALESCE(
                            EXCLUDED.label,
                            permissions.label
                        ),

                        raw_metadata = COALESCE(
                            EXCLUDED.raw_metadata,
                            permissions.raw_metadata
                        ),

                        permission_type = EXCLUDED.permission_type,

                        source = EXCLUDED.source,

                        source_version = EXCLUDED.source_version,

                        verification_status = CASE

                            WHEN EXCLUDED.permission_type = 'aosp'
                            THEN 'source-provided'

                            ELSE permissions.verification_status

                        END

                    RETURNING permission_id;
                    """,
                    (
                        item["name"],
                        item["description"],
                        item["protection_level"],
                        item["source"],
                        item["permission_type"],
                        item["permission_group"],
                        item["label"],
                        getattr(
                            androguard,
                            "__version__",
                            "unknown"
                        ),
                        Jsonb(item["raw_metadata"]),
                        verification_status
                    )
                )

                # ----------------------------------
                # D. LINK PERMISSION TO APK VERSION
                # ----------------------------------

                permission_id = cursor.fetchone()[0]

                cursor.execute(
                    """
                    INSERT INTO app_permissions
                        (version_id, permission_id)

                    VALUES (%s, %s)

                    ON CONFLICT (version_id, permission_id)
                    DO NOTHING;
                    """,
                    (
                        version_id,
                        permission_id
                    )
                )

    return application_id, version_id


# --------------------------------------------------
# 4. IMPORT SUMMARY
# --------------------------------------------------

def print_import_summary(result, permission_data,
                         application_id, version_id):

    print("\n========== IMPORT SUMMARY ==========")

    print("Application:", result["application"]["name"])

    print("Package:", result["application"]["package"])

    print("Application ID:", application_id)

    print("Version ID:", version_id)

    print("\nPermission classification:")

    classifications = [
        "aosp",
        "third_party",
        "app_defined",
        "unknown"
    ]

    for classification in classifications:

        count = sum(
            item["permission_type"] == classification
            for item in permission_data
        )

        print(f"{classification}: {count}")

    print("\nTotal permissions:", len(permission_data))

    print("\nPostgreSQL import completed successfully!")


# --------------------------------------------------
# 5. MAIN EXECUTION
# --------------------------------------------------

def main():

    print("\n========== NAZAR PERMISSION IMPORTER ==========")

    if not APK_PATH.is_file():

        raise FileNotFoundError(
            f"APK not found: {APK_PATH}"
        )

    # Inspect APK using existing inspector.
    result = inspect_apk(APK_PATH)

    # Load APK for detailed permission extraction.
    app = APK(str(APK_PATH))

    # Extract and classify permissions.
    permission_data = get_permission_metadata(app)

    print("\nPermissions discovered:", len(permission_data))

    # Save application and permission information.
    application_id, version_id = save_application(
        result,
        permission_data
    )

    print_import_summary(
        result,
        permission_data,
        application_id,
        version_id
    )


if __name__ == "__main__":
    try:

        main()

    except Exception as error:

        print("\nIMPORT FAILED:", error)

        raise
