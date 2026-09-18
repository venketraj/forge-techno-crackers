import datetime
from soc_engine.elastic_client import get_es_client
from config.settings import INDEX_NAME

es = get_es_client()

def emit_telemetry_span(span_document: dict):
    """
    Stamps an OpenTelemetry-compatible span into Elasticsearch using ECS.
    Enforces refresh=True for instant search visibility during live execution.
    """
    span_document["@timestamp"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    es.index(index=INDEX_NAME, document=span_document, refresh=True)
    
    action_name = span_document.get("action", {}).get("name", "unknown")
    span_id = span_document.get("span", {}).get("id", "unknown")[:8]
    tainted = span_document.get("taint", {}).get("is_tainted", False)
    print(f"  --> [Telemetry Span] action={action_name} span={span_id}... tainted={tainted}")