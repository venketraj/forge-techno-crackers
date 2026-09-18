import re

from soc_engine.elastic_client import get_es_client
from soc_engine.rules import DEFAULT_DETECTION_RULES
from config.settings import INDEX_NAME

es = get_es_client()


def _parse_literal(value: str):
    value = value.strip()
    if value.lower() == "true":
        return True
    if value.lower() == "false":
        return False
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_parse_literal(part.strip()) for part in inner.split(",")]
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1]
    if value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    if "." in value:
        try:
            return float(value)
        except ValueError:
            return value
    try:
        return int(value)
    except ValueError:
        return value


def _rule_matches(alert: dict, condition: str) -> bool:
    if not condition:
        return False

    condition = condition.strip()
    if not condition:
        return False

    condition = condition.replace("== true", "== True").replace("== false", "== False")
    if " and " in condition or " or " in condition:
        parts = re.split(r"\s+(and|or)\s+", condition)
        if len(parts) == 3:
            left, op, right = parts
            left_result = _rule_matches(alert, left)
            right_result = _rule_matches(alert, right)
            return left_result and right_result if op == "and" else left_result or right_result

    for operator in (" in ", "==", ">=", "<=", "!=", ">", "<"):
        if operator in condition:
            left, right = condition.split(operator, 1)
            left_value = alert.get(left.strip())
            comparator = _parse_literal(right.strip())
            if operator == " in ":
                if isinstance(comparator, list):
                    return left_value in comparator
                return left_value == comparator
            if operator == "==":
                return left_value == comparator
            if operator == "!=":
                return left_value != comparator
            if operator == ">=":
                return (left_value or 0) >= comparator
            if operator == "<=":
                return (left_value or 0) <= comparator
            if operator == ">":
                return (left_value or 0) > comparator
            if operator == "<":
                return (left_value or 0) < comparator
            break

    return False


def _build_alert_from_row(session_id: str, columns: list[str], row: list) -> dict:
    alert = dict(zip(columns, row))
    if "taint.origin" in alert:
        alert["origin_source"] = alert["taint.origin"]
    if "action.name" in alert:
        alert["suspect_action"] = alert["action.name"]
    if "action.type" in alert:
        alert["action_type"] = alert["action.type"]
    if "action.cardinality" in alert:
        alert["max_cardinality"] = alert["action.cardinality"]
    if "taint.source_span_id" in alert:
        alert["source_span"] = alert["taint.source_span_id"]
    if "taint.is_tainted" in alert:
        alert["taint.is_tainted"] = bool(alert["taint.is_tainted"])
    if "@timestamp" in alert:
        alert["detected_time"] = alert["@timestamp"]
    if "session.id" not in alert and "session.id" in columns:
        alert["session.id"] = session_id
    if "agent.id" not in alert and "agent.id" in columns:
        alert["agent.id"] = alert.get("agent.id")
    alert.setdefault("session.id", session_id)
    return alert


def _select_matching_rule(alert: dict, rules: list[dict]) -> dict | None:
    for rule in rules:
        condition = rule.get("condition")
        if not condition:
            continue
        if _rule_matches(alert, condition):
            match = dict(alert)
            match["rule_id"] = rule.get("id")
            match["rule_name"] = rule.get("name")
            match["severity"] = rule.get("severity", "medium")
            match["fused_risk_score"] = float(rule.get("score", 100.0))
            return match
    return None


def run_esql_detector(session_id: str, rules: list[dict] | None = None) -> dict | None:
    """
    Evaluates runtime telemetry against a dynamic rule registry aligned to OWASP MCP agentic security patterns.
    Falls back to direct Elastic Search when the ES|QL query is unavailable or sparse.
    """
    active_rules = []
    if rules:
        active_rules.extend(rules)
    active_rules.extend(DEFAULT_DETECTION_RULES)

    try:
        es.indices.refresh(index=INDEX_NAME)
    except Exception as e:
        print(f"[!] Warning: Could not refresh index: {e}")

    query = f"""
    FROM {INDEX_NAME}
    | WHERE session.id == "{session_id}"
    | SORT action.cardinality DESC, @timestamp DESC
    | KEEP session.id, trace.id, agent.id, taint.is_tainted, taint.origin, taint.source_span_id, action.name, action.type, action.cardinality, @timestamp
    | LIMIT 200
    """

    try:
        response = es.esql.query(query=query)
        columns = [col["name"] for col in response.get("columns", [])]
        for row in response.get("values", []):
            alert = _build_alert_from_row(session_id, columns, row)
            match = _select_matching_rule(alert, active_rules)
            if match:
                return match
    except Exception as e:
        print(f"[!] Dynamic ES|QL Detection Failed: {str(e)}")

    try:
        result = es.search(
            index=INDEX_NAME,
            query={
                "bool": {
                    "filter": [{"term": {"session.id.keyword": session_id}}]
                }
            },
            size=200,
            sort=[{"@timestamp": "asc"}],
        )
        hits = result.get("hits", {}).get("hits", [])
        for hit in hits:
            source = hit.get("_source", {})
            taint = source.get("taint", {})
            action = source.get("action", {})
            row_alert = {
                "session.id": session_id,
                "trace.id": source.get("trace", {}).get("id"),
                "agent.id": source.get("agent", {}).get("id"),
                "taint.is_tainted": bool(taint.get("is_tainted")),
                "taint.origin": taint.get("origin"),
                "taint.source_span_id": taint.get("source_span_id"),
                "action.name": action.get("name"),
                "action.type": action.get("type"),
                "action.cardinality": action.get("cardinality"),
                "detected_time": source.get("@timestamp"),
            }
            match = _select_matching_rule(row_alert, active_rules)
            if match:
                return match
    except Exception as e:
        print(f"[!] Fallback ES Search Detection Failed: {str(e)}")

    return None