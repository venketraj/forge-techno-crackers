import requests
from config.settings import SARVAM_API_KEY, KIBANA_URL, ELASTIC_API_KEY

def generate_sarvam_summary(incident: dict, lang: str = "ta-IN") -> str:
    """Translates dynamic incident context into regional languages using Sarvam AI."""
    english_alert = (
        f"Critical Security Alert: SRE Agent '{incident.get('agent.id')}' hijacked in session '{incident.get('session.id')}'. "
        f"Untrusted provenance from '{incident.get('origin_source')}' induced unauthorized {incident.get('action_type')} "
        f"via tool '{incident.get('suspect_action')}'. Tier 3 Containment enforced: Session credentials revoked."
    )

    if not SARVAM_API_KEY:
        return english_alert

    headers = {
        "api-subscription-key": SARVAM_API_KEY,
        "Content-Type": "application/json"
    }
    payload = {
        "input": english_alert,
        "source_language_code": "en-IN",
        "target_language_code": lang,
        "mode": "formal"
    }
    try:
        r = requests.post("https://api.sarvam.ai/translate", json=payload, headers=headers, timeout=10)
        if r.status_code == 200:
            return r.json().get("translated_text", english_alert)
    except Exception:
        pass
    return english_alert

def create_kibana_case(incident: dict, localized_text: str) -> str:
    """Creates a case in Kibana with dynamic causal fields and required API schema."""
    headers = {
        "kbn-xsrf": "true",
        "Authorization": f"ApiKey {ELASTIC_API_KEY}",
        "Content-Type": "application/json"
    }
    case_payload = {
        "title": f"CRITICAL: Agent Hijack on {incident.get('agent.id')} ({incident.get('session.id', '')[:8]})",
        "description": (
            f"### Automated Causal Incident Brief\n\n"
            f"- **Session ID**: `{incident.get('session.id')}`\n"
            f"- **Action Type**: `{incident.get('action_type')}`\n"
            f"- **Suspect Tool**: `{incident.get('suspect_action')}`\n"
            f"- **ES|QL Behavioral Score**: `{incident.get('fused_risk_score')}` / 100.0\n"
            f"- **Root Cause Taint**: `{incident.get('origin_source')}`\n\n"
            f"#### Regional SOC Summary (Sarvam AI)\n"
            f"> {localized_text}\n\n"
            f"#### Containment Record\n"
            f"- **Tier**: Tier 3 Autonomous Revocation\n"
            f"- **Enforcement**: `aws:TokenIssueTime` credential invalidation"
        ),
        "tags": ["agentic-soc", "prompt-injection", "tier-3-revoked"],
        "severity": "critical",
        "connector": {
            "id": "none",
            "name": "none",
            "type": ".none",
            "fields": None
        },
        "owner": "securitySolution",
        "settings": {
            "syncAlerts": True
        }
    }
    try:
        res = requests.post(f"{KIBANA_URL}/api/cases", json=case_payload, headers=headers, timeout=10)
        if res.status_code in (200, 201):
            return res.json().get("id", "CASE-CREATED")
    except Exception:
        pass
    return "CASE-LOCAL-MOCK"