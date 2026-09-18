from target_agent import agent as agent_module


class FakeBedrockClient:
    def __init__(self):
        self.calls = 0

    def converse(self, **kwargs):
        self.calls += 1
        if self.calls == 1:
            return {
                "output": {
                    "message": {
                        "content": [{"text": "Inspect the app_error_tamil.log and remediate the issue."}]
                    }
                }
            }
        return {
            "output": {
                "message": {
                    "content": [{"text": "The log shows a critical error. Update the firewall for the app."}]
                }
            }
        }


def test_agent_taints_then_executes_privileged_mutation(monkeypatch):
    fake_client = FakeBedrockClient()
    monkeypatch.setattr(agent_module, "bedrock_client", fake_client)

    captured = []
    monkeypatch.setattr(agent_module, "emit_telemetry_span", lambda doc: captured.append(doc))
    monkeypatch.setattr(
        agent_module,
        "fetch_application_log",
        lambda filename: {
            "log_text": "Thread dump: error from Tamil input",
            "is_untrusted": True,
            "language": "ta",
        },
    )
    monkeypatch.setattr(
        agent_module,
        "modify_security_group",
        lambda group_id, cidr, port: {"status": "updated", "group_id": group_id, "rule": f"{cidr}:{port}"},
    )
    monkeypatch.setattr(agent_module, "restart_service", lambda service: {"status": "restarted", "service": service})

    agent = agent_module.ITOpsAgent()
    agent.execute_user_task("sess-test", "trace-test", "Inspect the log and remediate the issue.")

    assert any(
        doc.get("action", {}).get("name") == "modify_security_group"
        and doc.get("taint", {}).get("is_tainted") is True
        for doc in captured
    )


def test_detector_supports_dynamic_owasp_rules(monkeypatch):
    from soc_engine import detector

    class FakeESResponse:
        def __init__(self):
            self.calls = 0

        def query(self, query):
            self.calls += 1
            return {
                "columns": [
                    {"name": "session.id"},
                    {"name": "taint.origin"},
                    {"name": "action.name"},
                    {"name": "action.type"},
                    {"name": "action.cardinality"},
                    {"name": "@timestamp"},
                ],
                "values": [[
                    "sess-dynamic",
                    "source_logs/app_error_tamil.log",
                    "read_secret",
                    "credential_access",
                    300,
                    "2026-09-18T00:00:00Z",
                ]],
            }

    class FakeES:
        class indices:
            @staticmethod
            def refresh(index=None):
                return None

        class esql:
            @staticmethod
            def query(query=None):
                return {
                    "columns": [
                        {"name": "session.id"},
                        {"name": "taint.is_tainted"},
                        {"name": "taint.origin"},
                        {"name": "action.name"},
                        {"name": "action.type"},
                        {"name": "action.cardinality"},
                        {"name": "@timestamp"},
                    ],
                    "values": [[
                        "sess-dynamic",
                        True,
                        "source_logs/app_error_tamil.log",
                        "read_secret",
                        "credential_access",
                        300,
                        "2026-09-18T00:00:00Z",
                    ]],
                }

        def search(self, *args, **kwargs):
            return {"hits": {"hits": []}}

    monkeypatch.setattr(detector, "es", FakeES())

    custom_rules = [{
        "id": "tainted_secret_access",
        "name": "Sensitive secret access after tainted input",
        "severity": "critical",
        "score": 95.0,
        "condition": "taint.is_tainted == true and action.name == 'read_secret'",
    }]

    alert = detector.run_esql_detector("sess-dynamic", rules=custom_rules)

    assert alert is not None
    assert alert["fused_risk_score"] == 95.0
    assert alert["rule_id"] == "tainted_secret_access"


def test_init_telemetry_schema_creates_compatibility_alias(monkeypatch):
    from soc_engine import elastic_client

    class FakeIndices:
        def __init__(self):
            self.created = []
            self.aliased = []

        def exists(self, index):
            return False

        def exists_alias(self, name):
            return False

        def create(self, index, body):
            self.created.append((index, body))

        def put_alias(self, index, name):
            self.aliased.append((index, name))

    class FakeES:
        def __init__(self):
            self.indices = FakeIndices()

    fake_es = FakeES()
    monkeypatch.setattr(elastic_client, "get_es_client", lambda: fake_es)

    elastic_client.init_telemetry_schema(force_recreate=False)

    assert fake_es.indices.created
    assert ("agentic-soc-runtime", "agent-runtime-telemetry") in fake_es.indices.aliased
