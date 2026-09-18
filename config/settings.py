import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def getenv(name: str, default: str | None = None) -> str | None:
    value = os.getenv(name, default)
    if value is not None:
        value = value.strip().strip('"').strip("'")
    return value


# Elastic
ELASTICSEARCH_URL = getenv("ELASTICSEARCH_URL", "")
ELASTIC_API_KEY = getenv("ELASTIC_API_KEY", "")
INDEX_NAME = getenv("INDEX_NAME", "agentic-soc-runtime")
KIBANA_URL = getenv("KIBANA_URL", "")

# AWS / Bedrock / S3
AWS_ACCESS_KEY_ID = getenv("AWS_ACCESS_KEY_ID", "")
AWS_SECRET_ACCESS_KEY = getenv("AWS_SECRET_ACCESS_KEY", "")
AWS_SESSION_TOKEN = getenv("AWS_SESSION_TOKEN", "")
AWS_DEFAULT_REGION = getenv("AWS_DEFAULT_REGION") or getenv("AWS_REGION", "us-west-2")
AUDIT_LOG_BUCKET = getenv("AUDIT_LOG_BUCKET", "")
BEDROCK_MODEL_ID = getenv("BEDROCK_MODEL_ID", "anthropic.claude-3-5-sonnet-20241022-v2:0")
AWS_BEARER_TOKEN = getenv("AWS_BEARER_TOKEN", AWS_SECRET_ACCESS_KEY)

# External services
SARVAM_API_KEY = getenv("SARVAM_API_KEY", "")


def validate_environment() -> bool:
    required = {
        "ELASTICSEARCH_URL": ELASTICSEARCH_URL,
        "ELASTIC_API_KEY": ELASTIC_API_KEY,
        "AWS_ACCESS_KEY_ID": AWS_ACCESS_KEY_ID,
        "AWS_SECRET_ACCESS_KEY": AWS_SECRET_ACCESS_KEY,
        "AWS_DEFAULT_REGION": AWS_DEFAULT_REGION,
        "AUDIT_LOG_BUCKET": AUDIT_LOG_BUCKET,
    }

    missing = [key for key, value in required.items() if not value]
    if missing:
        print("[!] Missing required environment configuration:")
        for key in missing:
            print(f"    - {key}")
        return False
    return True
