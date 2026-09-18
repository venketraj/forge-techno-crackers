import sys
from elasticsearch import Elasticsearch, NotFoundError, ApiError
from config.settings import ELASTICSEARCH_URL, ELASTIC_API_KEY, INDEX_NAME

COMPATIBILITY_ALIAS = "agent-runtime-telemetry"


def _ensure_compatibility_alias(es: Elasticsearch, index_name: str = INDEX_NAME):
    """Creates a Kibana-friendly alias so the dashboard can discover the runtime telemetry index."""
    try:
        alias_exists = es.indices.exists_alias(name=COMPATIBILITY_ALIAS)
        if alias_exists:
            return
        es.indices.put_alias(index=index_name, name=COMPATIBILITY_ALIAS)
        print(f"[+] Created compatibility alias '{COMPATIBILITY_ALIAS}' -> '{index_name}'.")
    except Exception as exc:
        print(f"[!] Warning: compatibility alias '{COMPATIBILITY_ALIAS}' was not created: {exc}")


def get_es_client() -> Elasticsearch:
    """Returns an authenticated Elasticsearch client."""
    if not ELASTICSEARCH_URL or not ELASTIC_API_KEY:
        raise ValueError("ELASTICSEARCH_URL and ELASTIC_API_KEY must be configured.")
    return Elasticsearch(ELASTICSEARCH_URL, api_key=ELASTIC_API_KEY)


def init_telemetry_schema(force_recreate: bool = False):
    """Initializes the runtime telemetry index and an alias for the Kibana data view."""
    es = get_es_client()

    mapping = {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "trace": {"properties": {"id": {"type": "keyword"}}},
                "span": {"properties": {"id": {"type": "keyword"}, "parent_id": {"type": "keyword"}}},
                "session": {"properties": {"id": {"type": "keyword"}}},
                "agent": {"properties": {"id": {"type": "keyword"}, "role": {"type": "keyword"}}},
                "action": {
                    "properties": {
                        "name": {"type": "keyword"},
                        "type": {"type": "keyword"},
                        "cardinality": {"type": "long"},
                        "parameters": {"type": "object", "enabled": False},
                    }
                },
                "taint": {
                    "properties": {
                        "is_tainted": {"type": "boolean"},
                        "origin": {"type": "keyword"},
                        "trust_level": {"type": "keyword"},
                        "source_span_id": {"type": "keyword"},
                        "metadata": {
                            "properties": {
                                "language": {"type": "keyword"},
                                "source_ref": {"type": "keyword"},
                            }
                        },
                    }
                },
            }
        }
    }

    try:
        if es.indices.exists(index=INDEX_NAME):
            if force_recreate:
                print(f"[-] Deleting existing index '{INDEX_NAME}'...")
                es.indices.delete(index=INDEX_NAME)
            else:
                print(f"[*] Index '{INDEX_NAME}' already exists. Ensuring compatibility alias exists.")
                _ensure_compatibility_alias(es)
                return

        es.indices.create(index=INDEX_NAME, body=mapping)
        print(f"[+] Index '{INDEX_NAME}' initialized successfully with ECS taint mapping.")
        _ensure_compatibility_alias(es)
    except NotFoundError:
        raise RuntimeError(
            f"Elastic index setup failed: index '{INDEX_NAME}' is missing or the API key does not have index permissions. "
            "Check ELASTICSEARCH_URL, ELASTIC_API_KEY, and deployment index permissions."
        )
    except ApiError as exc:
        raise RuntimeError(
            f"Elastic API error while creating '{INDEX_NAME}': {exc}") from exc


if __name__ == "__main__":
    init_telemetry_schema(force_recreate=True)