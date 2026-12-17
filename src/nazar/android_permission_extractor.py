
import hashlib
import json
import xml.etree.ElementTree as ET

from datetime import datetime, timezone
from pathlib import Path


# ==================================================
# 1. PROJECT CONFIGURATION
# ==================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

XML_PATH = (
    PROJECT_ROOT
    / "data"
    / "external"
    / "android"
    / "android_framework_manifest.xml"
)

OUTPUT_DIR = PROJECT_ROOT / "data" / "processed"

OUTPUT_PATH = (
    OUTPUT_DIR / "android_permissions.json"
)

ANDROID_NAMESPACE = (
    "{http://schemas.android.com/apk/res/android}"
)

SOURCE_INFO = {
    "repository": "platform/frameworks/base",
    "revision": "refs/heads/main",
    "path": "core/res/AndroidManifest.xml",
    "blob_id": "2371c3e15e93c3a832349d959f8a1a392ac71291",
}


# ==================================================
# 2. FILE HASHING
# ==================================================

def calculate_sha256(file_path):

    sha256_hash = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(
            lambda: file.read(4096),
            b""
        ):
            sha256_hash.update(chunk)

    return sha256_hash.hexdigest()


# ==================================================
# 3. ATTRIBUTE NORMALIZATION
# ==================================================

def normalize_attribute_name(key):
    """
    Normalize Android XML attribute names.

    Handles:
    1. Standard ElementTree namespace format.
    2. android.label format found in this source.
    3. Other unqualified attributes.
    """

    if key.startswith(ANDROID_NAMESPACE):

        attribute_name = key[len(ANDROID_NAMESPACE):]

        return "android:" + attribute_name

    if key.startswith("android."):

        attribute_name = key[len("android."):]

        return "android:" + attribute_name

    return key


def normalize_attributes(element):

    normalized = {}

    for key, value in element.attrib.items():

        normalized_key = normalize_attribute_name(key)

        normalized[normalized_key] = value

    return normalized


# ==================================================
# 4. ANDROID ATTRIBUTE EXTRACTION
# ==================================================

def get_android_attribute(element, attribute_name):
    """
    Retrieve an Android attribute.

    Checks the standard namespace first,
    then handles the non-standard android.attribute
    representation found in the source XML.
    """

    # Standard Android XML namespace
    namespaced_key = (
        ANDROID_NAMESPACE + attribute_name
    )

    value = element.get(namespaced_key)

    if value is not None:
        return value

    # Non-standard format found in the supplied XML
    alternate_key = "android." + attribute_name

    value = element.get(alternate_key)

    if value is not None:
        return value

    # Also support android:attribute if present literally
    alternate_key = "android:" + attribute_name

    value = element.get(alternate_key)

    if value is not None:
        return value

    # Finally, check an unqualified attribute
    return element.get(attribute_name)


# ==================================================
# 5. EXTRACT INDIVIDUAL PERMISSION
# ==================================================

def extract_permission(element):

    permission = {

        "name": get_android_attribute(
            element, "name"
        ),

        "label": get_android_attribute(
            element, "label"
        ),

        "description": get_android_attribute(
            element, "description"
        ),

        "permission_group": get_android_attribute(
            element, "permissionGroup"
        ),

        "protection_level": get_android_attribute(
            element, "protectionLevel"
        ),

        "permission_flags": get_android_attribute(
            element, "permissionFlags"
        ),

        "feature_flag": get_android_attribute(
            element, "featureFlag"
        ),

        "known_certs": get_android_attribute(
            element, "knownCerts"
        ),

        "background_permission": get_android_attribute(
            element, "backgroundPermission"
        ),

        "raw_attributes": normalize_attributes(element),
    }

    return permission


# ==================================================
# 6. EXTRACT ANDROID PERMISSION CATALOGUE
# ==================================================

def extract_android_permissions(xml_path):

    xml_path = Path(xml_path)

    if not xml_path.is_file():

        raise FileNotFoundError(
            f"Android framework XML not found: {xml_path}"
        )

    print("\nNAZAR Android Permission Extractor initialized!")

    print("Source:", xml_path.name)

    # Calculate source file hash
    source_hash = calculate_sha256(xml_path)

    # Parse XML
    try:

        tree = ET.parse(xml_path)

        root = tree.getroot()

    except ET.ParseError as error:

        raise ValueError(
            f"Unable to parse Android XML: {error}"
        ) from error

    permissions = []

    seen_permissions = set()

    duplicate_permissions = []

    # Extract direct permission declarations.
    # uses-permission elements are intentionally excluded.

    for element in root.findall("permission"):

        permission = extract_permission(element)

        permission_name = permission["name"]

        if not permission_name:
            continue

        # Duplicate detection
        if permission_name in seen_permissions:

            duplicate_permissions.append(
                permission_name
            )

            continue

        seen_permissions.add(permission_name)

        permissions.append(permission)

    # Sort permissions alphabetically
    permissions.sort(
        key=lambda item: item["name"]
    )

    # Extraction result
    result = {

        "source": {
            **SOURCE_INFO,

            "source_sha256": source_hash,

            "extracted_at": datetime.now(
                timezone.utc
            ).isoformat(),
        },

        "extraction": {

            "total_permissions": len(permissions),

            "duplicate_count": len(
                duplicate_permissions
            ),

            "element_extracted": "permission",

            "excluded_element": "uses-permission",
        },

        "permissions": permissions,

        "duplicate_permissions": duplicate_permissions,
    }

    return result


# ==================================================
# 7. SAVE RESULTS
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
# 8. VALIDATE EXTRACTION
# ==================================================

def validate_extraction(result):

    permissions = result["permissions"]

    if not permissions:

        raise ValueError(
            "No Android permissions were extracted."
        )

    names = [
        permission["name"]
        for permission in permissions
    ]

    if len(names) != len(set(names)):

        raise ValueError(
            "Duplicate permission names detected."
        )

    missing_protection_levels = [
        permission["name"]
        for permission in permissions
        if not permission["protection_level"]
    ]

    print("\n========== VALIDATION ==========")

    print(
        "Unique permission names:",
        len(set(names))
    )

    print(
        "Missing protection levels:",
        len(missing_protection_levels)
    )

    if missing_protection_levels:

        print(
            "Permissions missing protection levels:",
            missing_protection_levels[:10]
        )


# ==================================================
# 9. MAIN EXECUTION
# ==================================================

def main():

    result = extract_android_permissions(XML_PATH)

    validate_extraction(result)

    output_path = save_results(result)

    print("\n========== EXTRACTION SUMMARY ==========")

    print(
        "Total Android permissions:",
        result["extraction"]["total_permissions"]
    )

    print(
        "Duplicate permissions:",
        result["extraction"]["duplicate_count"]
    )

    print(
        "Source repository:",
        result["source"]["repository"]
    )

    print(
        "Source revision:",
        result["source"]["revision"]
    )

    print("\nExtraction completed successfully!")

    print("Results saved to:", output_path)


if __name__ == "__main__":

    try:

        main()

    except Exception as error:

        print("\nEXTRACTION FAILED:", error)

        raise
