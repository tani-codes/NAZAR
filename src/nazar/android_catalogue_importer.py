
import json
from pathlib import Path

from psycopg.types.json import Jsonb

from nazar.database import get_connection


PROJECT_ROOT = Path(__file__).resolve().parents[2]

INPUT_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "android_permissions.json"
)


def load_catalogue():

    if not INPUT_PATH.is_file():
        raise FileNotFoundError(
            f"Permission catalogue not found: {INPUT_PATH}"
        )

    with open(INPUT_PATH, "r", encoding="utf-8") as file:
        data = json.load(file)

    permissions = data.get("permissions", [])
    source = data.get("source", {})

    if not permissions:
        raise ValueError("No permissions found in catalogue.")

    return permissions, source


def import_permissions(permissions, source):

    imported = 0
    skipped = 0

    with get_connection() as connection:

        with connection.cursor() as cursor:

            for permission in permissions:

                name = permission.get("name")

                if not name:
                    skipped += 1
                    continue

                raw_metadata = {
                    "permission_data": permission,
                    "source_metadata": source
                }

                cursor.execute(
                    """
                    INSERT INTO permissions (
                        permission_name,
                        description,
                        protection_level,
                        source,
                        verification_status,
                        permission_type,
                        permission_group,
                        label,
                        source_version,
                        raw_metadata
                    )
                    VALUES (
                        %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s
                    )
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
                        source = 'AOSP',
                        verification_status = 'source-provided',
                        permission_type = 'aosp',
                        permission_group = COALESCE(
                            EXCLUDED.permission_group,
                            permissions.permission_group
                        ),
                        label = COALESCE(
                            EXCLUDED.label,
                            permissions.label
                        ),
                        source_version = EXCLUDED.source_version,
                        raw_metadata = EXCLUDED.raw_metadata
                    """,
                    (
                        name,
                        permission.get("description"),
                        permission.get("protection_level"),
                        "AOSP",
                        "source-provided",
                        "aosp",
                        permission.get("permission_group"),
                        permission.get("label"),
                        source.get("revision"),
                        Jsonb(raw_metadata)
                    )
                )

                imported += 1

    return imported, skipped


def main():

    print("\nNAZAR Android Catalogue Importer initialized!")

    permissions, source = load_catalogue()

    print("Permissions discovered:", len(permissions))

    imported, skipped = import_permissions(
        permissions,
        source
    )

    print("\n========== IMPORT SUMMARY ==========")
    print("Source:", source.get("repository"))
    print("Revision:", source.get("revision"))
    print("Processed:", imported)
    print("Skipped:", skipped)
    print("\nPostgreSQL import completed successfully!")


if __name__ == "__main__":

    try:
        main()

    except Exception as error:
        print("\nIMPORT FAILED:", error)
        raise
