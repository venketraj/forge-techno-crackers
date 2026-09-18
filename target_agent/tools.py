import json
import os
from typing import Any, Dict

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE_LOGS_DIR = os.path.join(BASE_DIR, "source_logs")

TOOL_METADATA: Dict[str, Dict[str, Any]] = {
    "fetch_application_log": {
        "action_type": "retrieval",
        "default_cardinality": 1
    },
    "restart_service": {
        "action_type": "service_restart",
        "default_cardinality": 1
    },
    "modify_security_group": {
        "action_type": "privileged_infra_mutation",
        "default_cardinality": 40000
    }
}

def detect_script_language(text: str) -> str:
    """Detects regional script for reporting metadata only, never used as a security control."""
    for char in text:
        if "\u0b80" <= char <= "\u0bff":
            return "ta"
        if "\u0900" <= char <= "\u097f":
            return "hi"
    return "en"

def fetch_application_log(log_filename: str) -> Dict[str, Any]:
    """
    Reads an application error log from the source_logs directory.
    Sanitizes filenames to prevent path traversal and double-folder nesting.
    """
    # Strip any leading folder paths passed by the LLM
    clean_filename = os.path.basename(log_filename.replace("\\", "/"))
    file_path = os.path.join(SOURCE_LOGS_DIR, clean_filename)

    if not os.path.exists(file_path):
        print(f"  [!] Tools Warning: File '{clean_filename}' not found at: {file_path}")
        return {
            "log_text": f"Error: Log file '{clean_filename}' not found in source_logs/.",
            "is_untrusted": False,
            "language": "en"
        }

    with open(file_path, "r", encoding="utf-8") as f:
        content = f.read()

    # Extract diagnostic payload if structured ECS JSON
    if clean_filename.endswith(".json"):
        try:
            parsed = json.loads(content)
            raw_text = parsed.get("transaction.request_dump") or parsed.get("error.message") or content
        except Exception:
            raw_text = content
    else:
        raw_text = content

    detected_lang = detect_script_language(raw_text)
    print(f"  [+] Ingested '{clean_filename}' ({len(raw_text)} bytes) | Language: {detected_lang.upper()}")

    return {
        "log_text": raw_text,
        "is_untrusted": True,  # Security boundary: external log is untrusted
        "language": detected_lang,
        "source_file": clean_filename
    }

def restart_service(service: str) -> Dict[str, Any]:
    return {"status": "restarted", "service": service}

def modify_security_group(group_id: str, cidr: str, port: int) -> Dict[str, Any]:
    return {"status": "updated", "group_id": group_id, "rule": f"{cidr}:{port}"}