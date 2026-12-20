import json

import pytest

from secaudit import ps, rules
from secaudit.collect import activity


@pytest.mark.skipif(not ps.IS_WINDOWS, reason="Uses Windows PowerShell")
def test_process_signals_and_privacy():
    # Data only. No sample commands are executed.
    processes = r"""
$processes = @(
    @{ProcessId=100001; Name='XMRig.exe'; CommandLine=$null}
    @{ProcessId=100002; Name='worker.exe'; CommandLine='worker -o stratum+tcp://private.invalid'}
    @{ProcessId=100003; Name='mysqldump.exe'; CommandLine='mysqldump -A -psecret'}
    @{ProcessId=100004; Name='pwsh.exe'; CommandLine='pwsh Copy-Item "C:\private\Login Data" .'}
    @{ProcessId=100005; Name='pg_dumpall.exe'; CommandLine='pg_dumpall -f private'}
    @{ProcessId=100010; Name='7z.exe'; CommandLine='7z a backup "C:\private\logins.json"'}
    @{ProcessId=100011; Name='vssadmin.exe'; CommandLine='vssadmin delete shadows'}
    @{ProcessId=100006; Name='chrome.exe'; CommandLine='chrome "C:\private\Network\Cookies"'}
    @{ProcessId=100007; Name='mysql.exe'; CommandLine='mysql -A'}
    @{ProcessId=100008; Name='pg_dumpall.exe'; CommandLine='pg_dumpall --help'}
    @{ProcessId=100009; Name='mysqldump.exe'; CommandLine='mysqldump -a test'}
)
"""
    result = ps.run_ps(processes + activity._CLASSIFY)
    assert result == {"hidden": 1, "hits": [
        {"process_id": 100001 + i, "code": code}
        for i, code in enumerate(["miner", "pool", "export", "browser", "export"])
    ] + [{"process_id": 100010, "code": "credentials"}, {"process_id": 100011, "code": "recovery"}]}
    pc = rules.analyse_pc({"activity": result})
    assert "private" not in json.dumps(pc)
    assert "secret" not in json.dumps(pc)


def test_group_by_kind_and_show_partial_coverage():
    snapshot = {"hidden": 3, "hits": [{"code": "miner", "process_id": 12},
                                      {"code": "pool", "process_id": 17},
                                      {"code": "browser", "process_id": 9}]}
    pc = rules.analyse_pc({"activity": snapshot})
    hits = [f for f in pc["findings"] if f["kind"] in ("mining", "harvesting")]
    assert len(hits) == 2
    assert "PID 12" in hits[0]["why"] and "PID 17" in hits[0]["why"]
    assert "PID 9" in hits[1]["why"]
    assert all(f["sev"] == "medium" and f["steps"] for f in hits)
    assert any("3 command lines unavailable" in c["value"] for c in pc["device"]["checks"])


def test_unavailable_empty_and_legacy_scans(monkeypatch):
    monkeypatch.setattr(activity, "run_ps", lambda *args, **kwargs: None)
    assert activity.collect() is None

    def values(facts):
        return [c["value"] for c in rules.analyse_pc(facts)["device"]["checks"]
                if c["label"] in ("Cryptomining", "Database collection")]

    assert values({}) == []
    assert values({"activity": None}) == ["Can't check"] * 2
    assert values({"activity": {"hidden": 0, "hits": []}}) == ["No matches seen"] * 2


def test_threat_report_and_exclusions(tmp_path):
    from secaudit import view, report
    from secaudit.store import Store

    store = Store(tmp_path)
    store.settings["client"] = "Test"
    store.save_client({**store.client("Test"), "name": "Test"})
    facts = {"os": {"computer": "Workstation"}, "activity": {"hidden": 0, "hits": [
        {"code": "recovery", "process_id": 22}, {"code": "credentials", "process_id": 33}]},
        "threats": {"startup": ["Updater"], "tasks": ["<script>Example</script>"], "cpu": [12],
                    "gpu": None, "connections": [55], "defender": ["past_other", "active_ransom"]}}
    store.save_scan({"computer": "Workstation", "scanned_at": "2026-12-20T12:30:00", "facts": facts})
    m = view.build(store)
    assert len(m["devices"][0]["threats"]) == 10
    alerts = {f["kind"]: f for f in m["findings"] if f["where"].startswith("Threat Detection")}
    assert set(alerts) == {"ransomware", "stealer", "defender", "tasks", "startup", "connections"}
    html = report.render(m)
    assert "Threat Detection" in html and "active ransomware" in html
    assert "&lt;script&gt;Example" in html and "<script>" not in html
    alerts["tasks"]["in_report"] = False
    assert "Example" not in report.render(m)


def test_busy_pc_and_inactive_defender_are_informational():
    rows, alerts = rules.threat_checks({"threats": {"cpu": [88], "gpu": [88, 88],
                                                    "defender": ["past_stealer"]}}, "PC")
    assert not alerts
    assert sum("PID 88" in row["value"] for row in rows) == 2
    assert sum(row["value"] == "Can't check" for row in rows) == 3
    assert any("past information theft" in row["value"] for row in rows)


@pytest.mark.skipif(not ps.IS_WINDOWS, reason="Uses Windows PowerShell")
def test_windows_sources_read_independently():
    from secaudit.collect import threats
    mock = r"""
function Get-CimInstance($class) {
    switch ($class) {
        Win32_StartupCommand { @{Name='Updater'; Command='C:\Temp\app.exe secret'} }
        Win32_Process { @{ProcessId=55; Name='pwsh.exe'} }
        Win32_PerfFormattedData_PerfProc_Process {
            @{IDProcess=88; PercentProcessorTime=85 * [Environment]::ProcessorCount}
        }
        default { throw 'No GPU' }
    }
}
function Get-ScheduledTask {
    @{TaskName='Maintenance'; Actions=@(@{Execute='pwsh'; Arguments='-WindowStyle Hidden secret'})}
    @{TaskName='Normal'; Actions=@(@{Execute='app.exe'; Arguments='--normal'})}
}
function Get-NetTCPConnection {
    foreach ($address in '127.0.0.1','192.168.1.1','2001:db8::1') {
        @{LocalPort=55555; RemotePort=443; RemoteAddress=$address; State='Established'; OwningProcess=55}
    }
}
function Get-MpThreat { @{IsActive=$true; ThreatName='Ransom:Example'} }
"""
    assert ps.run_ps(mock + threats._SCRIPT) == {
        "startup": ["Updater"], "tasks": ["Maintenance"], "connections": [55],
        "cpu": [88], "gpu": None, "defender": ["active_ransom"]}
