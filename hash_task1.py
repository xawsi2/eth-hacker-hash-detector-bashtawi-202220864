#!/usr/bin/env python3

import re
import sys
import hashlib

HASH_TYPES_BY_LENGTH = {
    32: "MD5",
    40: "SHA1",
    64: "SHA256",
    96: "SHA384",
    128: "SHA512",
}

def is_valid_hex(s: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]+", s))

def detect_hash_type(hash_string: str) -> dict:
    if hash_string is None:
        return {"status": "error", "message": "No input provided."}

    cleaned = hash_string.strip()

    if not cleaned:
        return {"status": "error", "message": "Empty input. Please provide a hash string."}

    if not is_valid_hex(cleaned):
        return {"status": "error", "message": "Input is not valid hexadecimal (allowed characters: 0-9, a-f)."}

    length = len(cleaned)
    possible_type = HASH_TYPES_BY_LENGTH.get(length)

    if possible_type is None:
        return {
            "status": "unknown",
            "message": (
                f"Hex string length {length} does not match "
                "MD5 (32), SHA1 (40), SHA256 (64), SHA384 (96), or SHA512 (128)."
            ),
            "length": length,
        }

    return {
        "status": "ok",
        "message": f"Detected hash type: {possible_type}",
        "length": length,
        "type": possible_type,
    }

def generate_md5(plaintext: str) -> dict:
    if plaintext is None:
        return {"status": "error", "message": "No input provided."}

    cleaned = plaintext.strip()

    if not cleaned:
        return {"status": "error", "message": "Empty input. Please provide a plaintext string."}

    md5_hash = hashlib.md5(cleaned.encode("utf-8")).hexdigest()

    return {
        "status": "ok",
        "message": "MD5 hash generated successfully.",
        "plaintext": cleaned,
        "md5": md5_hash,
    }

def print_detection_result(result: dict) -> None:
    print("=" * 50)
    print(result["message"])

    if result["status"] == "ok":
        print(f"Length       : {result['length']} characters")
        print(f"Hash Type    : {result['type']}")
    elif result["status"] == "unknown":
        print(f"Length       : {result['length']} characters")

def print_md5_result(result: dict) -> None:
    print("=" * 50)
    print(result["message"])

    if result["status"] == "ok":
        print(f"Plaintext    : {result['plaintext']}")
        print(f"MD5 (hex)    : {result['md5']}")

def interactive_menu() -> None:
    while True:
        print("\n" + "=" * 50)
        print(" Hash Type Detector & MD5 Generator")
        print("=" * 50)
        print("1) Detect hash type")
        print("2) Generate MD5 from plaintext")
        print("3) Exit")
        choice = input("Choose an option (1-3): ").strip()

        if choice == "1":
            hash_input = input("\nEnter hash to detect: ")
            result = detect_hash_type(hash_input)
            print_detection_result(result)

        elif choice == "2":
            plaintext = input("\nEnter plaintext to generate MD5: ")
            result = generate_md5(plaintext)
            print_md5_result(result)

        elif choice == "3":
            print("\nExiting. Goodbye.")
            break

        else:
            print("\nInvalid choice. Please enter 1, 2, or 3.")

def print_usage() -> None:
    print("Usage:")
    print("  Interactive menu mode:")
    print("    python3 hash_task1.py")
    print()
    print("  One-shot hash detection mode:")
    print("    python3 hash_task1.py <hash_string>")
    print()
    print("Description:")
    print("  If <hash_string> is provided as an argument, the program will try")
    print("  to detect its hash type based on hexadecimal validation and length.")
    print("  Without arguments, the interactive menu is started.")

def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help"):
        print_usage()
        return

    if len(sys.argv) > 1:
        hash_input = sys.argv[1]
        result = detect_hash_type(hash_input)
        print_detection_result(result)
        return

    interactive_menu()

if __name__ == "__main__":
    main()


