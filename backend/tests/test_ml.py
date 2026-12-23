from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from sentinel.events import Event
from sentinel.ml.features import FEATURES, featurize
from sentinel.ml.job import ML_RULE_ID, last_closed_bucket, score_recent
from sentinel.ml.model import AnomalyModel
from sentinel.models import Alert
from sentinel.parsers import parse_line
from sentinel.services.alerts import upsert_alert
from sentinel.services.storage import store_events
from sentinel.simulator import ATTACKER_NETS, Simulator

T0 = datetime(2026, 3, 1, tzinfo=UTC)


def _events(lines):
    return [
        parse_line(s.line, s.source_type, host=s.host, now=s.ts + timedelta(seconds=1))
        for s in lines
    ]


@pytest.fixture(scope="module")
def model() -> AnomalyModel:
    return AnomalyModel().fit(featurize(_events(Simulator(1).normal(T0, timedelta(hours=6)))))


def test_features():
    evs = [
        Event(
            ts=T0 + timedelta(seconds=i),
            source="sshd",
            category="authentication",
            action="ssh_login",
            outcome="failure",
            src_ip="203.0.113.1",
            user=f"u{i % 3}",
            message="",
        )
        for i in range(12)
    ] + [
        Event(
            ts=T0,
            source="nginx",
            category="web",
            action="http_request",
            outcome="failure",
            src_ip="203.0.113.1",
            message="",
            fields={"http.status": 404, "http.path": "/x", "http.user_agent": "ua"},
        ),
        Event(
            ts=T0, source="sshd", category="authentication", action="x", message=""
        ),  # no address
    ]
    (w,) = featurize(evs)
    f = w.as_dict()
    assert list(f) == list(FEATURES)
    assert w.events == 13
    assert f["failure_ratio"] == 1.0
    assert f["distinct_users"] == 3
    assert f["distinct_user_agents"] == 1
    assert f["auth_ratio"] == pytest.approx(12 / 13)


def test_detects_attacks_with_few_false_positives(model):
    sim = Simulator(2)
    windows = featurize(_events(sim.mixed(T0 + timedelta(days=1), timedelta(hours=3), attacks=30)))
    labels = [w.src_ip.startswith(ATTACKER_NETS) for w in windows]
    metrics = model.evaluate(windows, labels)
    assert metrics["recall"] >= 0.9
    assert metrics["precision"] >= 0.7
    assert model.info()["metrics"] == metrics


def test_explanations_name_the_drivers(model):
    scan = featurize(_events(Simulator(3).web_scan(T0)))
    (exp,) = model.predict(scan)
    assert exp.is_anomaly and exp.severity == "high"
    assert "http_4xx_log" in exp.out_of_range
    assert exp.top_features and all(f["direction"] == "above" for f in exp.top_features)
    assert model.predict([]) == []


def test_needs_enough_training_data():
    with pytest.raises(ValueError):
        AnomalyModel().fit([])


def test_save_and_load(model, tmp_path):
    path = tmp_path / "m" / "model.joblib"
    model.save(path)
    loaded = AnomalyModel.load(path)
    assert loaded is not None and loaded.version == model.version
    assert AnomalyModel.load(tmp_path / "missing.joblib") is None


def _closed_bucket() -> datetime:
    """Start of the last whole 5-minute bucket, so a scan placed in it is scored complete."""
    return last_closed_bucket(datetime.now(UTC), 300)


async def test_scoring_job_creates_explained_alerts(model, sessionmaker):
    start = _closed_bucket()
    lines = Simulator(4).web_scan(start + timedelta(seconds=10))
    async with sessionmaker.begin() as session:
        await store_events(session, _events(lines))
    async with sessionmaker.begin() as session:
        candidates = await score_recent(session, model, 300, now=start + timedelta(seconds=300))
        assert len(candidates) == 1
        cand = candidates[0]
        assert cand.rule_id == ML_RULE_ID and cand.detector == "ml"
        assert cand.entity == f"src_ip={lines[0].src_ip}"
        assert cand.explanation["top_features"]
        assert 0 < len(cand.event_ids) <= 20  # evidence for the analyst
        await upsert_alert(session, cand, timedelta(minutes=30))
    async with sessionmaker() as session:
        alert = await session.scalar(select(Alert))
        assert alert is not None and "drivers" in alert.description


async def test_worker_runs_anomaly_detection(model, redis, sessionmaker, monkeypatch, tmp_path):
    from sentinel.config import get_settings
    from sentinel.worker import Worker

    path = tmp_path / "model.joblib"
    model.save(path)
    monkeypatch.setattr(get_settings(), "model_path", path)
    worker = Worker(redis, sessionmaker, consumer="ml")
    assert await worker.run_anomaly_detection() == 0  # no model loaded yet
    await worker.setup()
    start = _closed_bucket()
    async with sessionmaker.begin() as session:
        await store_events(session, _events(Simulator(5).web_scan(start + timedelta(seconds=10))))
    now = start + timedelta(seconds=360)  # bucket end plus the 60 s grace
    assert await worker.run_anomaly_detection(now=now) == 1
    assert await worker.run_anomaly_detection(now=now) == 0  # each bucket is scored once
