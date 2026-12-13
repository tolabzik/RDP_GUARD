"""Windows proxy control flow using real local stores and an offline transport."""
import json
import sqlite3

import pytest

from rdp_guard.proxy_client import binding_id
from rdp_guard.windows.proxy_export import NativeProxyExporter
from test_native_proxy_export import Api, NOW
from test_proxy_client import worker, receipt
from test_proxy_integration import binding, proof
from test_recovery import confirmed, restart


def connect(guard, *, enforce=False):
    guard.clock.now = NOW - 1
    if enforce:
        confirmed(guard)
    guard.clock.now = NOW
    cfg = dict(binding(guard), backend_id="win")
    guard.dispatch("proxy-configure", {"binding": cfg}, "test")
    if enforce:
        guard.store.set("proxy_status", proof(guard))
        cfg["mode"] = "enforce"
        guard.dispatch("proxy-configure", {"binding": cfg, "confirmation": "ENABLE PROXY BLOCKS"}, "test")
    return cfg


class Cycles:
    def __init__(self, count):
        self.remaining = count

    def is_set(self):
        return self.remaining == 0

    def wait(self, seconds):
        self.remaining -= 1


def test_outgoing_startup_waits_and_does_not_clear_linux_bans(guard):
    connect(guard, enforce=True)
    guard.clock.now += 6
    restored = restart(guard)
    probe, sent = worker(restored, now=[guard.clock()])
    probe.step()
    assert not sent and restored.store.get("proxy_status")["waiting_for_guard"]
    assert restored.store.get("proxy_outbox") is None
    restored.tick(force=True)
    assert restored.mode == "ACTIVE"
    probe.step()
    assert [v["mode"] for v in sent] == ["enforce"]
    restored.dispatch("monitor-only", {}, "test")
    probe.step()
    assert sent[-1]["mode"] == "monitor"


def test_repeated_status_write_failure_is_logged_then_retried(guard, monkeypatch):
    connect(guard, enforce=True)
    probe, sent = worker(guard)
    original = guard.store.set
    failed = []

    def failing(key, value):
        if key == "proxy_status" and len(failed) < 2:
            failed.append(key)
            raise sqlite3.OperationalError("sensitive data")
        original(key, value)

    monkeypatch.setattr(guard.store, "set", failing)
    probe.stop = Cycles(2)
    probe.run()
    assert len(failed) == 2 and len(sent) == 2
    assert guard.store.get("proxy_status")["transport_healthy"]
    events = [r for r in guard.service_journal.recent() if r["component"] == "proxy"]
    assert [r["event"] for r in events] == ["connected", "retrying"]
    assert "sensitive data" not in json.dumps(events)


def test_rollover_and_recovery_keep_safe_diagnostic_evidence(guard):
    connect(guard)
    now = [NOW]
    probe, _ = worker(guard, now=now)
    probe.step()
    last_sent = guard.store.get("proxy_status")["last_sent_utc"]
    now[0] += 2
    api = Api()
    api.rollover = True
    probe.exporter = NativeProxyExporter(api, clock=lambda: now[0])
    probe.stop = Cycles(1)
    probe.run()
    broken = guard.store.get("proxy_status")
    assert guard.dispatch("proxy-status", {}, "test")["stale"] is True
    assert "вытеснено" in broken["error"]
    assert broken["last_sent_utc"] == last_sent and broken["last_log_bounds"]["oldest"]
    now[0] += 3
    guard.clock.now = now[0]
    recovered, _ = worker(guard, now=now)
    recovered.step()
    summary = guard.dispatch("diagnostics", {}, "test")["proxy"]
    status = summary["status"]
    assert status["transport_healthy"] and not status["error"] and not summary["stale"]
    assert status["last_recovered_utc"] and status["last_error"] == broken["error"]
    assert status["last_error_phase"] == "native evidence export"
    assert status["last_log_bounds"] == broken["last_log_bounds"]
    assert summary["events"][1]["event"] == "retrying"
    assert not any(k in json.dumps(summary) for k in ("key_file", "raw_xml", "client.pem", "binding_id"))


def test_pause_preserves_settings_and_never_restores_authority(guard):
    cfg = connect(guard, enforce=True)
    guard.dispatch("proxy-unblock", {"client_ip": "192.0.2.44"}, "test")
    guard.dispatch("proxy-configure", {"binding": {"enabled": False}}, "test")
    state = guard.dispatch("proxy-status", {}, "test")
    assert state["binding"] == dict(cfg, enabled=False, mode="monitor")
    assert not state["unblock_pending"]
    probe, sent = worker(guard)
    probe.step()
    assert sent == []
    guard.dispatch("proxy-configure", {"binding": dict(state["binding"], enabled=True)}, "test")
    probe.step()
    assert len(sent) == 1 and sent[0]["mode"] == "monitor"


@pytest.mark.parametrize("count", [50, 100])
@pytest.mark.parametrize("legacy", [False, True])
def test_unblock_queue_drains_before_deadline(guard, count, legacy):
    cfg = connect(guard)
    if not legacy:
        guard.store.set("proxy_status", dict(binding_id=binding_id(cfg), unblock_batch_limit=50))
    expected = [f"192.0.2.{n}" for n in range(1, count+1)]
    for client in expected:
        guard.dispatch("proxy-unblock", dict(client_ip=client), "test")
    now = [NOW]
    probe, sent = worker(guard, now=now)
    for cycle in range(0, 121, 5):
        now[0] = NOW + cycle
        assert not probe._unblocks(cfg, binding_id(cfg), now[0])
        if not guard.store.get("proxy_unblock_queue"):
            break
    assert not guard.store.get("proxy_unblock_queue")
    if legacy:
        assert [r["client_ip"] for r in sent] == expected
    else:
        assert len(sent) == count // 50
        assert [ip for r in sent for ip in r["client_ips"]] == expected


def test_old_worker_does_not_drop_requests_for_new_binding(guard):
    cfg = connect(guard)
    changed = dict(cfg, stream_id="other")
    guard.dispatch("proxy-configure", {"binding": changed}, "test")
    guard.dispatch("proxy-unblock", {"client_ip": "192.0.2.25"}, "test")
    probe, sent = worker(guard)
    assert probe._unblocks(cfg, binding_id(cfg), NOW) == 0
    assert not sent
    assert guard.dispatch("proxy-status", {}, "test")["unblock_pending"] == ["192.0.2.25"]


def test_unacknowledged_unblock_does_not_inhibit_evidence(guard):
    cfg = connect(guard, enforce=True)

    def rejected(endpoint, envelope):
        if endpoint == "/v1/unblock":
            raise OSError("transient")
        return receipt()

    probe, sent = worker(guard, sender=rejected)
    args = {"client_ip": "192.0.2.123"}
    guard.dispatch("proxy-unblock", args, "test")
    probe.step()
    assert sent[-1]["mode"] == "enforce"
    assert guard.store.get("proxy_status")["unblock_error"]
    assert guard.dispatch("proxy-status", {}, "test")["unblock_pending"] == [args["client_ip"]]
    assert probe._unblocks(cfg, binding_id(cfg), NOW + 121) == 1
    assert guard.dispatch("proxy-status", {}, "test")["unblock_failed"] == [args["client_ip"]]
    guard.dispatch("proxy-unblock", args, "test")
    assert not guard.dispatch("proxy-status", {}, "test")["unblock_failed"]
