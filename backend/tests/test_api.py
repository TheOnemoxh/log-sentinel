import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from sentinel.models import Agent, Alert, AlertComment, EventRecord, RuleState
from sentinel.services.queue import RawQueue
from tests.conftest import auth

AUTH_LINE = "Dec 17 06:00:01 bastion sshd[1]: Failed password for root from 203.0.113.7 port 2 ssh2"


async def test_health_metrics_and_docs(app_client):
    assert (await app_client.get("/healthz")).json() == {"status": "ok"}
    assert "sentinel_events_ingested_total" in (await app_client.get("/metrics")).text
    resp = await app_client.get("/api/openapi.json")
    assert resp.status_code == 200
    assert resp.headers["x-content-type-options"] == "nosniff"


async def test_login_and_me(app_client, admin):
    bad = await app_client.post(
        "/api/v1/auth/login", json={"email": "admin@example.com", "password": "nope"}
    )
    assert bad.status_code == 401
    unknown = await app_client.post(
        "/api/v1/auth/login", json={"email": "who@example.com", "password": "x"}
    )
    assert unknown.status_code == 401 and unknown.json() == bad.json()
    ok = await app_client.post(
        "/api/v1/auth/login",
        json={"email": "ADMIN@example.com", "password": "correct horse battery"},
    )
    assert ok.status_code == 200
    token = ok.json()["access_token"]
    me = await app_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.json()["role"] == "admin"


async def test_login_is_rate_limited_per_ip(app_client, admin):
    codes = [
        (
            await app_client.post(
                "/api/v1/auth/login", json={"email": f"user{i}@example.com", "password": "x"}
            )
        ).status_code
        for i in range(11)
    ]
    assert codes[-1] == 429 and set(codes[:10]) == {401}


async def test_account_locks_after_repeated_failures(app_client, admin, redis):
    login = {"email": "admin@example.com", "password": "x"}
    codes = [
        (await app_client.post("/api/v1/auth/login", json=login)).status_code for _ in range(6)
    ]
    assert codes[:5] == [401] * 5 and codes[5] == 429
    # Locked even with the right password, and from a different client address.
    await redis.delete(*[k async for k in redis.scan_iter("sentinel:rl:*")])
    good = {"email": "admin@example.com", "password": "correct horse battery"}
    locked = await app_client.post("/api/v1/auth/login", json=good)
    assert locked.status_code == 429 and "Retry-After" in locked.headers
    await redis.delete("sentinel:loginfail:admin@example.com")
    assert (await app_client.post("/api/v1/auth/login", json=good)).status_code == 200


async def test_auth_required_and_bad_tokens(app_client, analyst):
    assert (await app_client.get("/api/v1/alerts")).status_code == 401
    assert (
        await app_client.get("/api/v1/alerts", headers={"Authorization": "Bearer junk"})
    ).status_code == 401
    fake = auth(analyst)
    fake["Authorization"] = fake["Authorization"][:-3] + "abc"
    assert (await app_client.get("/api/v1/alerts", headers=fake)).status_code == 401


async def test_user_management_is_admin_only(app_client, admin, analyst):
    body = {
        "email": "new@example.com",
        "name": "New",
        "password": "a-long-password-1",
        "role": "analyst",
    }
    assert (
        await app_client.post("/api/v1/users", json=body, headers=auth(analyst))
    ).status_code == 403
    assert (
        await app_client.post("/api/v1/users", json=body, headers=auth(admin))
    ).status_code == 201
    assert (
        await app_client.post("/api/v1/users", json=body, headers=auth(admin))
    ).status_code == 409
    users = (await app_client.get("/api/v1/users", headers=auth(analyst))).json()
    assert {u["email"] for u in users} == {
        "admin@example.com",
        "analyst@example.com",
        "new@example.com",
    }
    short = body | {"email": "x@example.com", "password": "short"}
    assert (
        await app_client.post("/api/v1/users", json=short, headers=auth(admin))
    ).status_code == 422


async def test_agent_lifecycle_and_ingest(app_client, admin, analyst, redis, session):
    assert (
        await app_client.post("/api/v1/agents", json={"name": "web-01"}, headers=auth(analyst))
    ).status_code == 403
    created = await app_client.post("/api/v1/agents", json={"name": "web-01"}, headers=auth(admin))
    assert created.status_code == 201
    key = created.json()["api_key"]
    assert key.startswith("lsk_")
    dup = await app_client.post("/api/v1/agents", json={"name": "web-01"}, headers=auth(admin))
    assert dup.status_code == 409
    agent = await session.scalar(select(Agent).where(Agent.name == "web-01"))
    assert agent is not None and key not in agent.key_hash

    body = {
        "events": [
            {"line": AUTH_LINE, "source_type": "auth"},
            {"line": "x" * 9000},
            {"line": "a\x00b"},
        ]
    }
    resp = await app_client.post("/api/v1/ingest", json=body, headers={"X-API-Key": key})
    assert resp.status_code == 202
    assert resp.json() == {"accepted": 1, "rejected": 2, "duplicate": False}
    queue = RawQueue(redis)
    await queue.ensure_group()
    msgs = await queue.read("t", block_ms=10)
    assert [m.line for _, m in msgs] == [AUTH_LINE]
    assert msgs[0][1].agent_id == str(agent.id)

    listed = (await app_client.get("/api/v1/agents", headers=auth(analyst))).json()
    assert listed[0]["events_received"] == 1 and listed[0]["last_seen"]

    assert (
        await app_client.delete(f"/api/v1/agents/{agent.id}", headers=auth(admin))
    ).status_code == 204
    revoked = await app_client.post("/api/v1/ingest", json=body, headers={"X-API-Key": key})
    assert revoked.status_code == 401
    assert (
        await app_client.delete(f"/api/v1/agents/{uuid.uuid4()}", headers=auth(admin))
    ).status_code == 404


async def test_ingest_rejects_bad_keys_and_big_requests(app_client, agent_key):
    body = {"events": [{"line": AUTH_LINE}]}
    for key in (None, "nope", "lsk_deadbeef_wrong", agent_key[:-2] + "xx"):
        headers = {"X-API-Key": key} if key else {}
        assert (
            await app_client.post("/api/v1/ingest", json=body, headers=headers)
        ).status_code == 401
    too_many = {"events": [{"line": "x"}] * 1001}
    assert (
        await app_client.post("/api/v1/ingest", json=too_many, headers={"X-API-Key": agent_key})
    ).status_code == 413
    huge = await app_client.post(
        "/api/v1/ingest",
        content=b"{" + b" " * 2_100_000 + b"}",
        headers={"X-API-Key": agent_key, "Content-Type": "application/json"},
    )
    assert huge.status_code == 413
    bad_type = {"events": [{"line": "x", "source_type": "windows"}]}
    assert (
        await app_client.post("/api/v1/ingest", json=bad_type, headers={"X-API-Key": agent_key})
    ).status_code == 422


async def test_ingest_rate_limit(app_client, agent_key, monkeypatch):
    from sentinel.config import get_settings

    monkeypatch.setattr(get_settings(), "ingest_rate_per_minute", 2)
    body = {"events": [{"line": AUTH_LINE}]}
    codes = [
        (
            await app_client.post("/api/v1/ingest", json=body, headers={"X-API-Key": agent_key})
        ).status_code
        for _ in range(3)
    ]
    assert codes == [202, 202, 429]


async def _event(session, **kw):
    record = EventRecord(
        id=uuid.uuid4(),
        ts=kw.pop("ts", datetime.now(UTC) - timedelta(minutes=1)),
        source=kw.pop("source", "sshd"),
        category=kw.pop("category", "authentication"),
        action=kw.pop("action", "ssh_login"),
        outcome=kw.pop("outcome", "failure"),
        message=kw.pop("message", "Failed password"),
        fields=kw.pop("fields", {}),
        **kw,
    )
    session.add(record)
    await session.commit()
    return record


async def test_event_search(app_client, analyst, session):
    await _event(session, src_ip="203.0.113.7", user="root")
    await _event(
        session, src_ip="10.0.0.5", user="alice", outcome="success", message="Accepted publickey"
    )
    await _event(
        session,
        source="nginx",
        category="web",
        action="http_request",
        src_ip="198.51.100.3",
        message="GET /.env 404",
        fields={"http.status": 404, "http.path": "/.env", "http.user_agent": "sqlmap/1.8"},
    )
    await _event(session, src_ip="203.0.113.8", ts=datetime.now(UTC) - timedelta(hours=3))

    async def q(query: str, **params):
        resp = await app_client.get(
            "/api/v1/events", params={"q": query, **params}, headers=auth(analyst)
        )
        return resp

    assert (await q("")).json()["total"] == 3
    assert (await q("src_ip:203.0.113.0/24")).json()["total"] == 1
    assert (await q("src_ip:10.0.0.5")).json()["items"][0]["user"] == "alice"
    assert (await q("outcome:failure AND NOT source:nginx")).json()["total"] == 1
    assert (await q("http.status:>=400")).json()["total"] == 1
    assert (await q("http.user_agent:*SQLMAP*")).json()["total"] == 1
    assert (await q('"Accepted publickey"')).json()["total"] == 1
    assert (await q("user:alice OR user:root")).json()["total"] == 2
    assert (await q("(user:alice OR user:root) outcome:success")).json()["total"] == 1
    page = (await q("", start=(datetime.now(UTC) - timedelta(hours=4)).isoformat())).json()
    assert page["total"] == 4 and sum(b["count"] for b in page["histogram"]) == 4
    assert len(page["histogram"]) in (48, 49)  # 4 h in 5-minute buckets, empty ones included
    for bad in ("src_ip:nonsense", "user:a AND", "(user:a", "bad-field!:x", "OR"):
        assert (await q(bad)).status_code == 422, bad
    future = datetime.now(UTC) + timedelta(hours=1)
    assert (
        await q("", start=future.isoformat(), end=datetime.now(UTC).isoformat())
    ).status_code == 422


async def test_search_injection_is_inert(app_client, analyst, session):
    await _event(session, src_ip="203.0.113.7", user="root")
    for attack in (
        "user:root' OR '1'='1",
        'message:"x\\" OR 1=1 --"',
        "fields.x:1);DROP TABLE events;--",
    ):
        resp = await app_client.get("/api/v1/events", params={"q": attack}, headers=auth(analyst))
        assert resp.status_code in (200, 422)
    assert (await app_client.get("/api/v1/events", headers=auth(analyst))).json()["total"] == 1


async def _alert(session, **kw) -> Alert:
    now = datetime.now(UTC)
    alert = Alert(
        rule_id=kw.pop("rule_id", "ssh-brute-force"),
        title=kw.pop("title", "SSH brute force"),
        description="",
        severity=kw.pop("severity", "high"),
        status=kw.pop("status", "new"),
        entity=kw.pop("entity", "src_ip=203.0.113.7"),
        group_key=kw.pop("group_key", {"src_ip": "203.0.113.7"}),
        mitre=kw.pop("mitre", ["T1110.001"]),
        explanation={},
        event_ids=kw.pop("event_ids", []),
        count=kw.pop("count", 12),
        first_seen=now - timedelta(minutes=5),
        last_seen=now,
        **kw,
    )
    session.add(alert)
    await session.commit()
    return alert


async def test_alert_triage_flow(app_client, admin, analyst, session):
    event = await _event(session, src_ip="203.0.113.7", user="root")
    alert = await _alert(session, event_ids=[str(event.id)])
    await _alert(
        session,
        rule_id="web-sql-injection",
        severity="medium",
        entity="src_ip=198.51.100.1",
        group_key={"src_ip": "198.51.100.1"},
        mitre=["T1190"],
    )

    listing = await app_client.get(
        "/api/v1/alerts", params={"severity": "high"}, headers=auth(analyst)
    )
    assert listing.json()["total"] == 1
    assert (
        await app_client.get("/api/v1/alerts", params={"entity": "198.51"}, headers=auth(analyst))
    ).json()["total"] == 1
    assert (
        await app_client.get("/api/v1/alerts", params={"rule_id": "x"}, headers=auth(analyst))
    ).json()["total"] == 0

    detail = (await app_client.get(f"/api/v1/alerts/{alert.id}", headers=auth(analyst))).json()
    assert [e["id"] for e in detail["events"]] == [str(event.id)]
    assert detail["events"][0]["src_ip"] == "203.0.113.7"

    patched = await app_client.patch(
        f"/api/v1/alerts/{alert.id}",
        json={"status": "investigating", "assignee_id": str(analyst.id)},
        headers=auth(analyst),
    )
    assert patched.status_code == 200
    body = patched.json()
    assert body["status"] == "investigating" and body["assignee_id"] == str(analyst.id)
    assert "assigned to Analyst" in body["comments"][0]["body"]

    comment = await app_client.post(
        f"/api/v1/alerts/{alert.id}/comments",
        json={"body": "<script>x</script> blocked at FW"},
        headers=auth(analyst),
    )
    assert comment.status_code == 201 and comment.json()["author"]["email"] == "analyst@example.com"

    closed = await app_client.patch(
        f"/api/v1/alerts/{alert.id}",
        json={"status": "closed_true_positive", "unassign": True},
        headers=auth(admin),
    )
    assert (
        closed.json()["status"] == "closed_true_positive" and closed.json()["assignee_id"] is None
    )
    assert len(closed.json()["comments"]) == 3

    open_only = await app_client.get(
        "/api/v1/alerts",
        params=[("status", "new"), ("status", "investigating")],
        headers=auth(analyst),
    )
    assert open_only.json()["total"] == 1

    missing = uuid.uuid4()
    assert (
        await app_client.get(f"/api/v1/alerts/{missing}", headers=auth(analyst))
    ).status_code == 404
    assert (
        await app_client.patch(f"/api/v1/alerts/{missing}", json={}, headers=auth(analyst))
    ).status_code == 404
    assert (
        await app_client.post(
            f"/api/v1/alerts/{missing}/comments", json={"body": "x"}, headers=auth(analyst)
        )
    ).status_code == 404
    bad_assignee = await app_client.patch(
        f"/api/v1/alerts/{alert.id}", json={"assignee_id": str(uuid.uuid4())}, headers=auth(analyst)
    )
    assert bad_assignee.status_code == 422
    bad_status = await app_client.patch(
        f"/api/v1/alerts/{alert.id}", json={"status": "deleted"}, headers=auth(analyst)
    )
    assert bad_status.status_code == 422
    assert await session.scalar(select(AlertComment).limit(1)) is not None


async def test_rules_listing_toggle_and_dry_run(app_client, admin, analyst, session):
    rules = (await app_client.get("/api/v1/rules", headers=auth(analyst))).json()
    by_id = {r["id"]: r for r in rules}
    assert len(rules) == 16 and by_id["ssh-brute-force"]["enabled"] is True
    assert by_id["ssh-success-after-failures"]["kind"] == "correlation"

    path = "/api/v1/rules/ssh-root-login"
    assert (
        await app_client.patch(path, json={"enabled": False}, headers=auth(analyst))
    ).status_code == 403
    off = await app_client.patch(path, json={"enabled": False}, headers=auth(admin))
    assert off.json()["enabled"] is False
    state = await session.get(RuleState, "ssh-root-login")
    await session.refresh(state)
    assert state.enabled is False
    assert (
        await app_client.patch("/api/v1/rules/nope", json={"enabled": False}, headers=auth(admin))
    ).status_code == 404

    for i in range(3):
        await _event(
            session,
            src_ip="203.0.113.7",
            user=f"user{i}",
            ts=datetime.now(UTC) - timedelta(seconds=30 - i),
        )
    source = (
        "id: three-users\ntitle: Three users\nlevel: low\nlogsource: {service: sshd}\n"
        "detection:\n  s: {action: ssh_login, outcome: failure}\n  timeframe: 5m\n"
        "  condition: s | count(user) by src_ip >= 3\n"
    )
    dry = await app_client.post(
        "/api/v1/rules/test", json={"source": source}, headers=auth(analyst)
    )
    assert dry.status_code == 200
    result = dry.json()
    assert result["events_scanned"] == 3
    assert [m["entity"] for m in result["matches"]] == ["src_ip=203.0.113.7"]
    bad = await app_client.post(
        "/api/v1/rules/test", json={"source": "id: x"}, headers=auth(analyst)
    )
    assert bad.status_code == 422


async def test_stats(app_client, analyst, session, redis):
    await _event(session, src_ip="203.0.113.7")
    await _alert(session)
    await _alert(
        session, rule_id="web-sql-injection", severity="medium", mitre=["T1190", "T1110.001"]
    )
    stats = (await app_client.get("/api/v1/stats", headers=auth(analyst))).json()
    assert stats["events_last_hour"] == 1
    assert stats["open_alerts"] == {"high": 1, "medium": 1}
    assert stats["top_sources"][0] == {"src_ip": "203.0.113.7", "alerts": 2, "hits": 24}
    assert {"technique": "T1110.001", "alerts": 2} in stats["techniques"]
    assert stats["queue_lag"] == 0
    model = (await app_client.get("/api/v1/model", headers=auth(analyst))).json()
    assert "loaded" in model


async def test_viewer_is_read_only(app_client, viewer, session):
    alert = await _alert(session)
    headers = auth(viewer)
    assert (await app_client.get("/api/v1/alerts", headers=headers)).json()["total"] == 1
    assert (await app_client.get(f"/api/v1/alerts/{alert.id}", headers=headers)).status_code == 200
    patch = await app_client.patch(
        f"/api/v1/alerts/{alert.id}", json={"status": "investigating"}, headers=headers
    )
    assert patch.status_code == 403
    note = await app_client.post(
        f"/api/v1/alerts/{alert.id}/comments", json={"body": "hi"}, headers=headers
    )
    assert note.status_code == 403
    assert (await app_client.get("/api/v1/events", headers=headers)).status_code == 200


async def test_admin_manages_users_and_actions_are_audited(app_client, admin, analyst, viewer):
    patch = await app_client.patch(
        f"/api/v1/users/{analyst.id}", json={"role": "viewer"}, headers=auth(admin)
    )
    assert patch.status_code == 200 and patch.json()["role"] == "viewer"
    self_demote = await app_client.patch(
        f"/api/v1/users/{admin.id}", json={"role": "analyst"}, headers=auth(admin)
    )
    assert self_demote.status_code == 409
    denied = await app_client.patch(
        f"/api/v1/users/{admin.id}", json={"is_active": False}, headers=auth(viewer)
    )
    assert denied.status_code == 403
    await app_client.post(
        "/api/v1/auth/login", json={"email": "admin@example.com", "password": "wrong"}
    )
    log = (await app_client.get("/api/v1/audit", headers=auth(admin))).json()
    actions = [e["action"] for e in log]
    assert "user.updated" in actions and "login.failed" in actions
    assert (await app_client.get("/api/v1/audit", headers=auth(analyst))).status_code == 403


async def test_agent_key_prefix_is_admin_only(app_client, admin, viewer, agent_key):
    as_admin = (await app_client.get("/api/v1/agents", headers=auth(admin))).json()
    as_viewer = (await app_client.get("/api/v1/agents", headers=auth(viewer))).json()
    assert as_admin[0]["key_prefix"] and as_viewer[0]["key_prefix"] is None
