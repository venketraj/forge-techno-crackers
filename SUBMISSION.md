# Agentic AI Runtime SOC

A language-agnostic SOC for autonomous agent misuse, built around runtime taint propagation and dynamic OWASP-inspired detection rules.

## Judge-facing demo artifact

The important evaluation artifact is in the `forge-demo-asset/` folder.

- Final presentation PDF: `forge-demo-asset/Agentic AI Runtime SOC_Final.pdf`
- The final slide includes the demo video link for reviewers.
- This PDF is the presentation-ready handoff artifact for judges and should be opened during the live walkthrough.

---

## Problem

Modern AI agents are usually granted broad operational permissions, but their runtime actions are not correlated with the untrusted data that caused them. A prompt injection or malicious log entry can steer the agent toward a valid tool call that still looks authorized, even when the requested action was never safe.

This is especially risky for multilingual or regional-language inputs. Traditional content filters look for suspicious wording, but the real security signal is the combination of:

1. untrusted input entering the session,
2. taint propagation through agent reasoning,
3. a privileged or high-impact action in the same execution path.

If those are not connected at runtime, a hijacked agent can remain inside its IAM boundaries while still causing real damage.

---

## Solution

This project builds an agent runtime SOC that detects misuse by observing behavior, not by inspecting prompt text. Every agent step emits telemetry with trace, session, agent, action, and taint metadata. If an untrusted source is later linked to a privileged infrastructure change in the same session, the system raises an alert and triggers containment.

The detection layer is intentionally dynamic. Instead of one hardcoded rule, we maintain a catalog of OWASP-style rules in `soc_engine/rules.py` for:

- tainted input reaching a privileged action,
- sensitive secret access after taint,
- tool fan-out anomalies,
- sensitive file access,
- cross-session propagation,
- external exfiltration.

This makes the detection logic extendable without rewriting the underlying pipeline.

---

## Why this matters

The core claim is simple: a malicious or compromised agent should not be judged only by the words it received, but by the action path it executed. The project proves that a session can be marked suspicious when tainted provenance and privileged mutation occur together.

This is language-agnostic. The same rule logic works for English, Hindi, Tamil, and mixed-language payloads because detection is based on provenance and behavior, not on script or translation.

---

## Architecture

```text
User input / application log
        |
        v
  target_agent.tools
  filename sanitization + taint metadata
        |
        v
  target_agent.agent
  Bedrock tool-calling loop
        |
        +--> target_agent.telemetry_wrapper
        |      writes ECS telemetry with taint fields
        v
  Elasticsearch runtime index
        |
        v
  soc_engine.detector
  dynamic OWASP rules + ES|QL correlation
        |
        +--> soc_engine.containment
        |      session-scoped revocation + S3 audit
        +--> soc_engine.reporter
               Kibana case creation + Sarvam summary
```

### Runtime implementation

- Runtime index: `agentic-soc-runtime`
- Kibana alias/data view: `agent-runtime-telemetry*`
- Elastic bootstrap: `soc_engine/elastic_client.py`
- Detection engine: `soc_engine/detector.py`
- Rule catalog: `soc_engine/rules.py`
- Agent loop and tool metadata: `target_agent/agent.py`, `target_agent/tools.py`
- Streamlit demo: `ui/app.py`

---

## Detection model

The actual detection is driven by dynamic, OWASP-aligned rules in `soc_engine/rules.py`.

Example rule pattern:

```python
condition = "taint.is_tainted == true and (action.type == 'privileged_infra_mutation' or action.cardinality >= 10000)"
```

This means the runtime flags a session when:

- the source input was marked as untrusted, and
- the same session performs a privileged mutation or a high-cardinality action.

This is the key behavioral rule for the demo. It is not tied to one static tool name or one language.

---

## Live demo flow

The terminal UI launches a deterministic demo in `ui/app.py`.

1. A log or operator task is ingested.
2. The agent reads the source and marks it as tainted.
3. The agent chooses a tool action.
4. The tool action is recorded as telemetry with `action.type`, `action.cardinality`, and `taint.*` fields.
5. The detector runs ES|QL checks against the current session.
6. If the rule matches, the system triggers containment and creates a Kibana case.

The project includes:

- clean baseline path,
- risky tainted action path,
- multilingual proof path (Tamil/Hindi),
- live Kibana case creation and telemetry view linkage.

---

## Containment

Containment is session-scoped and targeted to the compromised credential path rather than broad role shutdown. The logic revokes the attacker session by enforcing an `aws:TokenIssueTime` condition and writes a compliance audit record to S3.

This keeps the blast radius narrow while proving that the runtime SOC can act automatically when a risky pattern appears.

---

## Live validation status

The project was validated with fresh checks:

- Elasticsearch connectivity: `PING True`
- Elastic cluster metadata returned successfully
- Kibana case API test: HTTP `200 OK`
- Regression tests: `3 passed in 0.49s`

This confirms the telemetry pipeline, detection flow, and case creation path are working against the live Elastic Security deployment.

---

## How to run

```powershell
uv sync
uv run python -c "from soc_engine.elastic_client import init_telemetry_schema; init_telemetry_schema()"
uv run streamlit run ui/app.py
```

The app relies on the environment variables in `.env`, including:

- `ELASTICSEARCH_URL`
- `ELASTIC_API_KEY`
- `KIBANA_URL`
- AWS credentials and bucket config
- optional `SARVAM_API_KEY`

---

## What this project demonstrates

This is a working proof-of-concept agent SOC that shows:

- taint propagation inside the runtime,
- dynamic rule-based threat detection,
- language-agnostic detection,
- privileged action correlation,
- automated containment and evidence capture,
- Kibana-driven investigation workflow.

It is not a full production SOC, but it is a credible and fast-end-to-end harness that proves the detection model and the operational response path.
