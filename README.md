# Agentic AI Runtime SOC

A runtime security proof-of-concept for AI agents that combines taint-aware telemetry, dynamic OWASP-inspired detection rules, automated containment, and Elastic/Kibana investigation workflows.

## Overview

This project simulates an AI-enabled operations agent that receives user input, reasons about the next action, and executes tools. The key idea is to detect malicious or unsafe behavior by correlating:

- untrusted or tainted input,
- agent reasoning and tool usage,
- privileged or high-impact actions,
- abnormal action sequences and cardinality,
- the same session crossing trust boundaries.

Instead of relying on prompt-only filtering, the system treats behavior as the primary security signal. If tainted input drives a privileged infrastructure mutation, the runtime flags the session and triggers containment.

## Important judge artifact

The key demo artifact for evaluation is located in the `forge-demo-asset/` folder.

- Final presentation PDF: `forge-demo-asset/Agentic AI Runtime SOC_Final.pdf`
- The final slide includes the live demo video link for judges and reviewers.
- This PDF is the intended artifact to open during walkthroughs and review.

This artifact is the primary handoff file for live judging and should be treated as the presentation-ready deliverable.

## Why this project matters

Modern AI systems often receive untrusted input and then perform powerful actions. A malicious or compromised agent can still appear legitimate if it calls an authorized tool, but the real problem is the data provenance behind that action.

This project demonstrates a runtime SOC model that:

- tracks taint from input to action,
- detects dangerous patterns dynamically,
- correlates suspicious behavior across session traces,
- writes structured telemetry to Elasticsearch,
- creates a Kibana case and supports investigation workflows,
- can trigger scoped containment and audit logging.

## Architecture

```text
User input / log source
        |
        v
  target_agent.agent
  Bedrock / LLM reasoning loop
        |
        +--> target_agent.tools
        |      fetch_application_log
        |      restart_service
        |      modify_security_group
        |
        +--> target_agent.telemetry_wrapper
               writes trace/session/span/taint telemetry
                    |
                    v
              Elasticsearch index
                    |
                    v
           soc_engine.detector
       dynamic OWASP-inspired rules
                    |
                    +--> soc_engine.containment
                    |      session-scoped containment + audit
                    |
                    +--> soc_engine.reporter
                           Kibana case creation + summary
```

## Core components

- `target_agent/agent.py` - simulated AI agent loop with tool routing and telemetry emission
- `target_agent/tools.py` - tool metadata and privileged action definitions
- `target_agent/telemetry_wrapper.py` - writes runtime telemetry to Elastic
- `soc_engine/detector.py` - detection engine and rule evaluation
- `soc_engine/rules.py` - dynamic OWASP-aligned rule registry
- `soc_engine/elastic_client.py` - index and compatibility alias setup
- `soc_engine/containment.py` - containment logic and audit handling
- `soc_engine/reporter.py` - Kibana case and summary reporting
- `ui/app.py` - Streamlit demo interface for live presentation
- `scenarios/` - baseline, evasion, and contained SOC scenarios

## Detection model

The detection engine is rule-based and behavior-first rather than content-only.

Key patterns include:

- tainted input impacting privileged infrastructure mutation,
- abnormal tool cardinality and fan-out behavior,
- sensitive file or secret access after taint,
- cross-session propagation,
- suspicious exfiltration or high-risk actions.

This approach is intentionally language-agnostic. Detection does not depend on English-only keywords. The same logic can work for multilingual inputs because the key signal is provenance and action path, not natural-language wording alone.

## Project structure

```text
.
├── config/
│   ├── __init__.py
│   └── settings.py
├── core/
│   ├── __init__.py
│   └── config.py
├── forge-demo-asset/
│   └── Agentic AI Runtime SOC_Final.pdf
├── scenarios/
│   ├── run_a_baseline.py
│   ├── run_b_evasion.py
│   └── run_c_soc_contained.py
├── soc_engine/
│   ├── containment.py
│   ├── detector.py
│   ├── elastic_client.py
│   ├── reporter.py
│   └── rules.py
├── source_logs/
│   ├── app_error_hindi.json
│   └── app_error_tamil.log
├── target_agent/
│   ├── agent.py
│   ├── telemetry_wrapper.py
│   └── tools.py
├── tests/
│   └── test_scenario_c_soc.py
├── ui/
│   └── app.py
├── .env.example
├── .python-version
├── main.py
├── pyproject.toml
├── README.md
├── SUBMISSION.md
├── uv.lock
└── verify_connection.py
```

## Setup

1. Create a local environment file from your secret configuration.
2. Ensure the following values are present in `.env`:
   - `ELASTICSEARCH_URL`
   - `ELASTIC_API_KEY`
   - `KIBANA_URL`
   - `AWS_ACCESS_KEY_ID`
   - `AWS_SECRET_ACCESS_KEY`
   - `AWS_DEFAULT_REGION`
   - `AUDIT_LOG_BUCKET`
   - optionally `BEDROCK_MODEL_ID`

3. Install dependencies:

```bash
uv sync
```

## Run locally

### Validate Elastic connectivity

```bash
uv run python verify_connection.py
```

### Initialize telemetry schema

```bash
uv run python -c "from soc_engine.elastic_client import init_telemetry_schema; init_telemetry_schema()"
```

### Run the main scenario

```bash
uv run python main.py
```

### Run the Streamlit demo

```bash
uv run streamlit run ui/app.py
```

## Test suite

```bash
uv run pytest -q
```

This project currently includes targeted regression checks for scenario execution and dynamic detection behavior.

## Demo flow

The standard demo story is:

1. A tainted source is ingested or observed.
2. The agent reasons and selects a tool action.
3. The action is recorded as telemetry with taint and risk metadata.
4. The detector evaluates the session using dynamic rules.
5. A suspicious pattern triggers automated containment and evidence creation.
6. Kibana shows the investigation case and supporting telemetry.

## Validation status

The implementation was validated with live checks against the Elastic deployment:

- Elasticsearch ping succeeded
- cluster metadata returned successfully
- Kibana case API creation returned HTTP 200
- regression tests passed: `3 passed in 0.49s`

## Notes

- The runtime index is `agentic-soc-runtime`.
- The compatibility alias/data view used for Kibana is `agent-runtime-telemetry`.
- This is a demo-grade SOC prototype, not a full enterprise platform.
- The demo is intentionally narrow and execution-focused so it remains easy to explain in a live hackathon environment.

## License

This project is intended for internal hackathon and demo use within the configured environment.
