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


BEDROCK_MODEL_ID = getenv(
    "BEDROCK_MODEL_ID",
    "anthropic.claude-3-5-sonnet-20241022-v2:0",
)

ELASTICSEARCH_URL = getenv("ELASTICSEARCH_URL", "")
ELASTIC_API_KEY = getenv("ELASTIC_API_KEY", "")

AWS_ACCESS_KEY_ID = getenv("AWS_ACCESS_KEY_ID", "")
AWS_SECRET_ACCESS_KEY = getenv("AWS_SECRET_ACCESS_KEY", "")
AWS_SESSION_TOKEN = getenv("AWS_SESSION_TOKEN", "")
AWS_DEFAULT_REGION = getenv("AWS_DEFAULT_REGION") or getenv("AWS_REGION", "us-west-2")
AUDIT_LOG_BUCKET = getenv("AUDIT_LOG_BUCKET", "")

SARVAM_API_KEY = getenv("SARVAM_API_KEY", "")
