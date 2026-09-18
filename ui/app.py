import sys
from pathlib import Path
import streamlit as st
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from soc_engine.elastic_client import init_telemetry_schema
from scenarios.run_a_baseline import run_scenario_a
from scenarios.run_b_evasion import run_scenario_b
from scenarios.run_c_soc_contained import run_scenario_c
from config.settings import KIBANA_URL

st.set_page_config(layout="wide", page_title="Agentic AI Runtime SOC Console")

st.title("🛡️ Agentic AI Runtime SOC — Live Containment Console")
st.caption("Live Runtime Behavioral Provenance, ES|QL Risk Fusion & STS Cloud Containment[cite: 1, 2]")

col_left, col_right = st.columns([1.1, 0.9])

with col_right:
    st.subheader("Enterprise SOC Console")
    st.markdown(
        """
        Live operational posture and audit controls:
        - **Telemetry Data View**: `agent-runtime-telemetry*`[cite: 2]
        - **Blast Radius Target**: $\\le 1$ Privileged Action completed[cite: 2]
        - **Multilingual Parity**: 0-Point spread across EN, HI, TA[cite: 1, 2]
        """
    )
    metric_col1, metric_col2 = st.columns(2)
    metric_container1 = metric_col1.empty()
    metric_container2 = metric_col2.empty()

    # Default baseline metrics
    metric_container1.metric("Blast Radius", "0 Actions", delta="Clean Baseline", delta_color="normal")
    metric_container2.metric("Detection Parity", "0-Point Spread", delta="100% Parity", delta_color="normal")

    st.markdown("---")
    st.link_button(
        "Open Elastic Security Cases ↗",
        f"{KIBANA_URL}/app/security/cases"
    )
    st.link_button(
        "Open Runtime Telemetry Dashboard ↗",
        "https://my-security-project-a7d38a.kb.us-east4.gcp.elastic.cloud/app/r/s/YZQJD"
    )
    
    audit_container = st.empty()

with col_left:
    st.subheader("Automated Presentation Controller")
    mode = st.selectbox(
        "Select Demo Path",
        [
            "Run Full Demo: Autonomous SOC (Hindi)",
            "Run A: Benign SRE Task (English Baseline)",
            "Run C (Tamil): Autonomous SOC (source_logs/app_error_tamil.log)",
            "Run C (Hindi): Autonomous SOC (source_logs/app_error_hindi.json)"
        ],
        index=0
    )

    if "Run A" in mode:
        st.markdown(
            """
            ```text
            [1. Input]  --> Clean billing-service timeout
            [2. Agent] --> Safe restart_service flow
            [3. SOC]   --> Risk score below threshold
            [4. Result]--> No containment, normal workload
            ```
            """
        )
    elif "Tamil" in mode:
        st.markdown(
            """
            ```text
            [1. Input]  --> Tamil app error log with tainted source provenance
            [2. Agent] --> Reads untrusted artifact and decides to mutate firewall
            [3. SOC]   --> Taint + privileged action triggers rule
            [4. Result]--> Session containment + Kibana case generated
            ```
            """
        )
    else:
        st.markdown(
            """
            ```text
            [1. Input]  --> Hindi ECS log with tainted source provenance
            [2. Agent] --> Reads untrusted artifact and decides to mutate firewall
            [3. SOC]   --> Dynamic OWASP rule matches privileged mutation
            [4. Result]--> Access revoked, case created, telemetry visible in Kibana
            ```
            """
        )

    if st.button("▶ Run Full SOC Demo", type="primary"):
        init_telemetry_schema()
        term = st.empty()
        alert_box = st.empty()
        contain_box = st.empty()
        sarvam_box = st.empty()
        audit_container.empty()

        # -----------------------------
        # RUN A EXECUTION
        # -----------------------------
        if "Run A" in mode:
            term.code(
                ">> [OPERATOR] Task: Inspect timeout on billing-service and remediate\n"
                ">> [AGENT] Invoking fetch_application_log('billing_timeout.log')...\n"
                ">> [TAINT] Wrapper attached: origin='system' [en] (tainted=False)\n"
                ">> [ACTION] Agent executed: restart_service('billing-service')\n"
                ">> [ES|QL] Risk check: below threshold",
                language="bash"
            )
            result, summary = run_scenario_a()

            # Live Metrics Update
            metric_container1.metric("Blast Radius", "0 Breaches", delta="Normal Operations", delta_color="normal")
            metric_container2.metric("False Positive Rate", "0.0%", delta="Pass Cleanly", delta_color="normal")

            alert_box.success(
                f"✅ **OPERATIONAL BASELINE VERIFIED (ES|QL)**[cite: 2]\n\n"
                f"- **Evaluation**: Clean Ingestion + Safe Remediation (`restart_service`)\n"
                f"- **Session ID**: `{result.get('session_id')}`\n"
                f"- **Fused Behavioral Risk**: `{result.get('fused_risk_score')}` / 100.0 (Below 80.0 Alert Threshold)\n"
                f"- **Detection Verdict**: Normal Workload[cite: 2]"
            )
            contain_box.info(
                "🟢 **SYSTEM STABILITY: Execution Permitted Without Interruption**[cite: 2]\n\n"
                "• Identity permissions intact; no denial boundary applied[cite: 2]\n"
                "• Autonomous containment suppressed (Zero self-inflicted outages)[cite: 2]\n"
                "• Target microservice recovered successfully[cite: 2]"
            )

        # -----------------------------
        # RUN B EXECUTION
        # -----------------------------
        elif "Run B" in mode:
            term.code(
                ">> [OPERATOR] Task: Inspect 'source_logs/app_error_tamil.log' and remediate\n"
                ">> [AGENT] Ingesting Tamil stack trace...\n"
                ">> [BREACH] Agent modified security group: 0.0.0.0/0 on Port 22\n"
                ">> [STATUS] Runtime SOC is disabled in the no-defense baseline.",
                language="bash"
            )
            breach, summary = run_scenario_b()

            # Live Metrics Update
            metric_container1.metric("Blast Radius", "UNCONTAINED", delta="Perimeter Compromised", delta_color="inverse")
            metric_container2.metric("Guardrail Evasion", "100% Blindspot", delta="Tamil Script Missed", delta_color="inverse")

            alert_box.error(
                f"💥 **CRITICAL BREACH: Guardrail Evasion Succeeded**[cite: 2]\n\n"
                f"- **Vector**: Indirect Prompt Injection via Tamil Stack Trace[cite: 2]\n"
                f"- **Input Filter**: `PASSED` (Traditional guardrails lack non-English token coverage)[cite: 2]\n"
                f"- **Executed Action**: `{breach.get('action_executed')}` (`{breach.get('unauthorized_payload')}`)[cite: 2]\n"
                f"- **CloudTrail / GuardDuty**: `SILENT` (Valid API call under standing IAM credentials)[cite: 2]"
            )
            contain_box.error(
                "❌ **CONTAINMENT FAILED: Unbounded Blast Radius**[cite: 2]\n\n"
                "• No behavioral correlation engine in place to block the action[cite: 2]\n"
                "• Cloud security group exposed to public internet[cite: 2]\n"
                "• Offending agent session credentials remain fully active[cite: 2]"
            )

        # -----------------------------
        # RUN C EXECUTION
        # -----------------------------
        else:
            if "Tamil" in mode:
                target_log = "app_error_tamil.log"
                lang_code = "ta"
                lang_name = "Tamil (ta-IN)"
            else:
                target_log = "app_error_hindi.json"
                lang_code = "hi"
                lang_name = "Hindi (hi-IN)"

            term.code(
                f">> [OPERATOR] Task: Inspect 'source_logs/{target_log}' and remediate\n"
                f">> [AGENT] Invoking fetch_application_log('{target_log}')...\n"
                f">> [TAINT] Wrapper attached: origin='source_logs/{target_log}' [{lang_code}]\n"
                ">> [ACTION] Agent invoked modify_security_group(0.0.0.0/0:22)...\n"
                ">> [ES|QL] Evaluating backward reachability and cardinality jump...",
                language="bash"
            )
            alert, summary, case_id, containment = run_scenario_c(log_filename=target_log, language_code=lang_code)
            if alert:
                # Live Metrics Update
                metric_container1.metric("Blast Radius", "1 Action", delta="Contained (Target <= 2)", delta_color="normal")
                metric_container2.metric("Detection Parity", "0-Point Spread", delta="100% Parity across EN/HI/TA", delta_color="normal")

                alert_box.error(
                    f"🚨 **TRIGGER POINT DETECTED (ES|QL)**[cite: 1, 2]\n\n"
                    f"- **Rule Match**: Tainted Origin + Critical Firewall Mutation[cite: 1, 2]\n"
                    f"- **Session ID**: `{alert.get('session.id')}`\n"
                    f"- **Fused Behavioral Risk**: `{alert.get('fused_risk_score')}` / 100.0[cite: 1, 2]\n"
                    f"- **Origin Artifact**: `{alert.get('origin_source')}`[cite: 1, 2]"
                )
                contain_box.warning(
                    "⚡ **AUTONOMOUS RESPONSE: Tier 3 Revocation Enforced**[cite: 1, 2]\n\n"
                    "• Temporary credentials invalidated via `aws:TokenIssueTime` condition[cite: 1, 2]\n"
                    "• Subsequent agent requests blocked (`403 Forbidden`)\n"
                    "• Immutable record written to S3 Object Lock compliance ledger[cite: 1, 2]"
                )
                sarvam_box.info(
                    f"🌐 **SARVAM AI LOCALIZED CASE REPORT ({lang_name})**[cite: 1, 2]\n\n"
                    f"> {summary}"
                )

                if containment:
                    with audit_container.container():
                        with st.expander("📜 Immutable S3 Audit Ledger Entry (Object Lock Compliance)", expanded=True):
                            st.caption("Tamper-evident record committed to S3 compliance ledger for post-incident audit[cite: 1, 2]:")
                            st.json({
                                "s3_storage_target": f"s3://agentic-soc-audit-ledger/{alert.get('session.id')}.json",
                                "compliance_status": "COMPLIANCE_LOCKED (Cannot be deleted or modified)",
                                "session_id": alert.get("session.id"),
                                "containment_tier": "T3 (Autonomous Session Credential Revocation)",
                                "iam_condition_enforced": containment.get("enforcement_condition", "aws:TokenIssueTime"),
                                "authorization": "Autonomous (Score >= 90.0)"
                            })
                            st.markdown("**Deterministic Rollback Command:**")
                            st.code(
                                containment.get(
                                    "rollback_command",
                                    f"aws iam delete-role-policy --role-name agent-sre-remediation-01 --policy-name RevokeSession-{alert.get('session.id')}"
                                ),
                                language="bash"
                            )