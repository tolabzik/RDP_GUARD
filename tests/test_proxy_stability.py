"""Regression cases for recovery, accounting and operator actions on the agent."""
from copy import deepcopy
from dataclasses import replace

import pytest

from rdp_guard.proxy_agent import Agent, LeasedFirewall, utc
from rdp_guard.proxy_firewall import ProxyFirewallError
from test_proxy_agent import setup_agent
from test_proxy_firewall import FakeNft, native_objects

CERT = "a" * 64


def refresh(agent, env, clock, *, empty=True):
    data = deepcopy(env)
    doc = data["document"]
    if empty:
        doc.update(events=[], event_count=0)
    doc.update(requested_start_utc=utc(clock[0] - 35), requested_end_utc=utc(clock[0] - 5),
               query_start_utc=utc(clock[0] - 40), exported_at_utc=utc(clock[0]))
    for key in ("before", "after"):
        doc["log_coverage"][key]["observed_at_utc"] = utc(clock[0])
    agent.handle("/v1/evidence", data, CERT)
    agent.tick()


@pytest.mark.parametrize("count,gap", [(20, False), (21, False), (11, True)])
def test_restore_rate_limited_bans_without_losing_live_leases(tmp_path, monkeypatch, count, gap):
    old, env, clock, capture, _ = setup_agent(tmp_path, enforce=True)
    old.db.executemany("INSERT INTO bans VALUES (?,?,?)",
        [(f"198.51.100.{i}", clock[0]-65*i, clock[0]+1800) for i in range(1, count+1)])
    old.close()
    monkeypatch.setattr("rdp_guard.proxy_firewall.sys.platform", "linux")
    fw = LeasedFirewall(old.config, clock=old.clock)
    fw.backend.runner = FakeNft(fw.backend.config)
    fw.backend.monotonic = old.clock
    agent = Agent(old.config, capture, firewall=fw, clock=old.clock, monotonic=old.clock)
    try:
        for i in range(13):
            capture.value["healthy"] = not (gap and i == 1)
            refresh(agent, env, clock)
            status = agent.status()
            if not capture.value["healthy"]:
                assert status["active_bans"] == 0
            else:
                expected = count if i == 12 else (9 if gap and i > 1 else min(20, count))
                assert status["active_bans"] == expected
                assert status["deferred_bans"] == count - expected
                assert status["mode"] == "enforce"
                assert len(fw.backend._recent_additions) <= 20
            clock[0] += 5
        assert agent.db.execute("SELECT MIN(expires) FROM bans").fetchone()[0] == clock[0] - 65 + 1800
    finally:
        agent.close()


def test_back_to_back_unblocks_do_not_suspend_other_leases(tmp_path, monkeypatch):
    agent, env, clock, _, _ = setup_agent(tmp_path, enforce=True)
    monkeypatch.setattr("rdp_guard.proxy_firewall.sys.platform", "linux")
    agent.monotonic = agent.clock
    fw = agent.firewall = LeasedFirewall(agent.config, clock=agent.clock)
    fw.backend.runner = FakeNft(fw.backend.config)
    fw.backend.monotonic = agent.clock
    clients = ["198.51.100.7", "198.51.100.8", "198.51.100.9"]
    agent.db.executemany("INSERT INTO bans VALUES (?,?,?)",
                         [(ip, clock[0] - 10, clock[0] + 1800) for ip in clients])
    refresh(agent, env, clock)
    for ip in clients[:2]:
        clock[0] += 0.1
        agent.handle("/v1/unblock", dict(stream_id="rdp", backend_id="windows", client_ip=ip), CERT)
        agent.tick()
    clock[0] += 1
    agent.tick()
    assert set(agent.applied_until) == {clients[2]}
    assert agent.status()["mode"] == "enforce"
    agent.close()


@pytest.mark.parametrize("entry", [
    {"prefix": {"addr": "192.0.2.0", "len": 24}},
    {"elem": {"val": {"prefix": {"addr": "192.0.2.0", "len": 24}}}},
    {"range": ["192.0.2.0", "192.0.2.255"]},
])
def test_existing_trusted_network_recovered_from_nft_json(tmp_path, monkeypatch, entry):
    agent, _, _, _, _ = setup_agent(tmp_path, enforce=True)
    monkeypatch.setattr("rdp_guard.proxy_firewall.sys.platform", "linux")
    fw = LeasedFirewall(agent.config, clock=agent.clock)
    old = replace(fw.backend.config, whitelist=("192.0.2.0/24",))
    fake = fw.backend.runner = FakeNft(old)
    fake.objects = native_objects(old)
    fake.objects[2]["set"]["elem"] = [entry]
    assert fw.sync({}) == {}
    agent.close()


def test_whitelist_migration_checked_and_atomic(tmp_path, monkeypatch):
    agent, _, clock, _, _ = setup_agent(tmp_path, enforce=True)
    monkeypatch.setattr("rdp_guard.proxy_firewall.sys.platform", "linux")
    initial = LeasedFirewall(agent.config, clock=agent.clock)
    fake = FakeNft(initial.backend.config)
    initial.backend.runner = fake
    initial.sync({"198.51.100.7": 30})
    cfg = dict(agent.config, whitelist=["203.0.113.50/32", "198.51.100.0/24"])
    updated = LeasedFirewall(cfg, clock=agent.clock)
    updated.backend.runner = fake
    before = deepcopy(fake.objects)
    fake.reject_check = True
    with pytest.raises(ProxyFirewallError, match="rejected"):
        updated.sync({})
    assert fake.objects == before
    fake.reject_check = False
    assert updated.sync({"198.51.100.7": 30, "192.0.2.11": 30}) == {"192.0.2.11": clock[0] + 30}
    applied = [k["input"] for a, k in fake.calls if a[1:] == ["-f", "-"]]
    assert len(applied) == 2 and applied[-1].startswith("delete table inet ")
    assert "create table inet " in applied[-1] and "198.51.100.0/24" in applied[-1]
    assert "198.51.100.7 timeout" not in applied[-1]
    agent.close()


@pytest.mark.parametrize("tamper", ["address", "marker", "rule", "scope"])
def test_no_migration_of_unknown_table(tmp_path, monkeypatch, tamper):
    agent, _, _, _, _ = setup_agent(tmp_path, enforce=True)
    monkeypatch.setattr("rdp_guard.proxy_firewall.sys.platform", "linux")
    fw = LeasedFirewall(agent.config, clock=agent.clock)
    settings = replace(fw.backend.config, whitelist=("192.0.2.0/24",))
    fake = FakeNft(settings)
    fw.backend.runner = fake
    fake.objects = native_objects(settings)
    if tamper == "address":
        fake.objects[2]["set"]["elem"] = ["198.51.100.1"]
    if tamper == "marker":
        fake.objects[0]["table"]["comment"] = "unrelated"
    if tamper == "rule":
        fake.objects[-1]["rule"]["expr"][-1] = {"accept": None}
    if tamper == "scope":
        fake.objects = native_objects(replace(settings, listener_port=40001))
    with pytest.raises(ProxyFirewallError):
        fw.sync({})
    assert all("-f" not in args for args, _ in fake.calls)
    agent.close()


def test_unresolved_count_is_unique_and_disappears_on_match(tmp_path):
    agent, env, clock, capture, _ = setup_agent(tmp_path, enforce=True)
    doc = env["document"]
    doc.update(events=doc["events"][:2], event_count=2)
    records = capture.value["records"]
    capture.value["records"] = [r for r in records if r["kind"] != "conntrack"]
    for i in range(3):
        refresh(agent, env, clock, empty=False)
        assert agent.status()["unresolved"] == 1
        clock[0] += 5
    capture.value["records"] = records
    agent.tick()
    assert agent.status()["matched"] == 1 and agent.status()["unresolved"] == 0
    agent.close()


def test_expiry_and_long_ban_visibility_without_history(tmp_path):
    agent, env, clock, _, _ = setup_agent(tmp_path, enforce=True)
    agent.config["ban_seconds"] = 86400
    agent.handle("/v1/evidence", env, CERT)
    agent.tick()
    clock[0] += 7201
    refresh(agent, env, clock)
    assert agent.status()["active_bans"] == 1
    query = dict(stream_id="rdp", backend_id="windows", query="198.51.100.7", status="blocked", offset=0, sort="ip")
    assert agent.handle("/v1/results", query, CERT)["total"] == 1
    agent.db.execute("DELETE FROM decisions")  # upgrade after old history cleanup
    assert agent.handle("/v1/results", query, CERT)["total"] == 1
    agent.handle("/v1/unblock", dict(stream_id="rdp", backend_id="windows", client_ip=query["query"]), CERT)
    agent.tick()
    assert agent.status()["active_bans"] == 0
    agent.close()


def test_normal_expiry_is_not_suspension(tmp_path):
    agent, env, clock, _, _ = setup_agent(tmp_path, enforce=True)
    agent.handle("/v1/evidence", env, CERT)
    agent.tick()
    clock[0] += 3601
    refresh(agent, env, clock)
    assert agent.status()["active_bans"] == 0
    assert agent.results()[0]["status"] == "expired"
    agent.close()


def test_batch_unblock_rejects_invalid_or_over_capacity_atomically(tmp_path, monkeypatch):
    agent, env, _, _, _ = setup_agent(tmp_path, enforce=True)
    agent.handle("/v1/evidence", env, CERT)
    agent.tick()
    request = dict(stream_id="rdp", backend_id="windows", client_ips=["198.51.100.7", "198.51.100.8"])
    for ips in ([], ["198.51.100.7", "*"], ["198.51.100.7"] * 51):
        with pytest.raises(ValueError):
            agent.handle("/v1/unblock", dict(request, client_ips=ips), CERT)
    monkeypatch.setattr("rdp_guard.proxy_agent.MAX_SUPPRESSIONS", 1)
    with pytest.raises(ValueError, match="capacity"):
        agent.handle("/v1/unblock", request, CERT)
    assert agent.db.execute("SELECT COUNT(*) FROM suppression").fetchone()[0] == 0
    assert agent.db.execute("SELECT COUNT(*) FROM bans").fetchone()[0] == 1
    monkeypatch.setattr("rdp_guard.proxy_agent.MAX_SUPPRESSIONS", 2)
    agent.handle("/v1/unblock", request, CERT)
    agent.tick()
    assert agent.status()["active_bans"] == 0
    assert agent.db.execute("SELECT COUNT(*) FROM suppression").fetchone()[0] == 2
    agent.close()
