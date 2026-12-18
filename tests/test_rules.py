import json
from datetime import date
from pathlib import Path

from secaudit import rules, view
from secaudit.store import Store

DATA = Path(__file__).parent / "data"


def load():
    return json.loads((DATA / "scan_win10.json").read_text())


def kinds(findings):
    return {f["kind"]: f["sev"] for f in findings}


def test_pc_findings():
    pc = rules.analyse_pc(load()["facts"], date(2026, 12, 17))
    k = kinds(pc["findings"])
    assert k["os_unsupported"] == "critical"
    assert k["av_off"] == "critical"
    assert k["firewall_off"] == "high"
    assert k["disk_unencrypted"] == "medium"  # desktop
    assert k["rdp_no_nla"] == "high"
    assert k["guest_on"] == "high"
    assert k["no_password"] == "high"
    assert k["daily_admin"] == "medium"
    assert k["stale_account"] == "low"
    assert k["risky_listen"] == "medium"
    assert "updates_stale" not in k  # unsupported OS already says it
    d = pc["device"]
    assert d["name"] == "ADMIN-PC" and d["os"] == "Windows 10 22H2" and d["av"] == "Off"
    assert d["status"] == "critical"


def test_windows11_support_dates():
    os = {"caption": "Microsoft Windows 11 Pro", "build": 26100, "edition": "Professional"}
    assert rules.os_status(os, date(2026, 12, 17), 5)[3] == "os_version_old"
    os["edition"] = "Enterprise"
    assert rules.os_status(os, date(2026, 12, 17), 5)[3] is None
    os.update(build=26200, edition="Professional")
    assert rules.os_status(os, date(2026, 12, 17), 5)[1] == "Supported"


def test_win10_on_esu_is_high_not_critical():
    os = {"caption": "Microsoft Windows 10 Pro", "build": 19045, "edition": "Professional"}
    assert rules.os_status(os, date(2026, 12, 17), 10)[3:] == ("os_extended", "high")


def test_network_and_email():
    s = load()
    net = rules.analyse_network(s["facts"], s["lan"], s["internet"], s["email"])
    k = kinds(net["findings"])
    assert k["wifi_open"] == "high"
    assert k["upnp_on"] == "medium"
    assert k["telnet_open"] == "high"
    assert k["internet_port_critical"] == "critical"
    assert k["no_dmarc"] == "medium"
    assert "no_spf" not in k
    titles = [f["title"] for f in net["findings"]]
    assert "Remote desktop open to the internet" in titles
    assert sum(1 for t in titles if t.startswith("Telnet")) == 2  # router and camera


def test_wifi_parse():
    w = rules.wifi_from_netsh(load()["facts"]["wifi"])
    assert w[0]["ssid"] == "HarbourDental-Guest" and w[0]["auth"] == "Open"
    assert rules.wifi_rating("WPA2-Personal")[1] == "good"
    assert rules.wifi_rating("WPA3-Personal")[0] == "WPA3"


def test_view_model_and_fixed_marks(tmp_path):
    st = Store(tmp_path)
    st.settings["client"] = "Harbour Dental"
    c = st.client()
    c["name"] = "Harbour Dental"
    st.save_client(c)
    st.save_scan(load())
    m = view.build(st)
    assert m["has_scan"] and 0 < m["score"]["score"] < 60
    assert any(d["name"] == "ADMIN-PC" and d["deep"] for d in m["devices"])
    assert not any(d["ip"] == "192.168.20.14" and not d["deep"] for d in m["devices"])
    assert any(a["name"] == "admin@harbourdental.example" and a["status"] == "high" for a in m["accounts"])
    first = m["findings"][0]
    assert first["sev"] == "critical"
    c = st.client()
    c["fixed"][first["id"]] = "2026-12-17T17:00:00"
    st.save_client(c)
    m2 = view.build(st)
    assert m2["score"]["score"] > m["score"]["score"]
    assert m2["findings"][0]["fixed"]
    assert view.summary_text(m2).startswith("Harbour Dental is in")


def test_second_pc_merges(tmp_path):
    st = Store(tmp_path)
    st.settings["client"] = "Harbour Dental"
    st.save_scan(load())
    other = load()
    other["computer"] = "RECEPTION-PC"
    other["scanned_at"] = "2026-12-17T15:00:00"
    other["facts"]["os"]["computer"] = "RECEPTION-PC"
    other["facts"]["net"]["ipv4"] = "192.168.20.11"
    st.save_scan(other)
    m = view.build(st)
    names = [d["name"] for d in m["devices"] if d["deep"]]
    assert names == ["ADMIN-PC", "RECEPTION-PC"]
    assert len(m["history"]) == 2


def test_score_shape():
    f = lambda sev: {"sev": sev, "area": "Devices"}  # noqa: E731
    assert rules.score([])["score"] == 100
    assert rules.score([f("critical")])["score"] == 74
    assert rules.score([f("high")])["score"] == 89
    mock = [f("critical")] * 2 + [f("high")] * 5 + [f("medium")] * 6 + [f("low")] * 4
    assert 55 <= rules.score(mock)["score"] <= 70


def test_reports_render(tmp_path):
    from secaudit import report
    st = Store(tmp_path)
    st.settings["client"] = "Harbour Dental"
    st.save_client({**st.client("Harbour Dental"), "name": "Harbour Dental"})
    st.save_scan(load())
    m = view.build(st)
    for kind in ("full", "summary", "checklist"):
        html = report.render(m, kind)
        assert "Harbour Dental" in html and "<script" not in html
    assert "Antivirus is switched off" in report.render(m, "full")
    assert report.file_name(m, "summary", "17-Dec-2026_04-12-PM") == "Harbour Dental - Security summary - 17-Dec-2026_04-12-PM.pdf"


def test_network_device_details():
    from secaudit.collect import identify, lan
    assert identify.maker("B8:27:EB:01:02:03").startswith("Raspberry Pi")
    assert identify.is_private_mac("DA:A1:19:00:00:01") and identify.maker("DA:A1:19:00:00:01") == ""
    assert lan.guess_kind([8009], "", False) == "TV or media player"
    assert lan.guess_kind([], "", False, "Synology") == "Network storage"
    assert lan.guess_kind([], "Nintendo Switch", False) == "Games console"
    assert lan.guess_kind([], "", False, "", True) == "Phone, tablet or laptop"
    scan = json.loads((DATA / "scan_win10.json").read_text())
    devs = {d["ip"]: d for d in rules.lan_devices(scan["lan"])}
    cam = devs["192.168.20.70"]
    assert cam["name"] == "DS-2CD2143G2-I" and cam["vendor"]
    assert any(r["label"] == "Model" and r["value"] == "DS-2CD2143G2-I" for r in cam["net"])
    tv = devs["192.168.20.95"]
    assert "Chromecast casting" in tv["announces"]
    assert any("valid until" in s["detail"] for s in tv["services"])
    router = devs["192.168.20.1"]
    assert any(s["port"] == 23 and s["tone"] == "bad" for s in router["services"])
    assert any("sign-in page that isn't encrypted" in s["detail"] for s in router["services"])


def test_hotspot_told_apart_from_router():
    iphone = {"router": True, "ports": [21, 53, 49152, 62078], "mac": "4E:79:75:7E:B5:64", "private_mac": True}
    assert rules.hotspot(iphone, "172.20.10.0/28") == "iPhone hotspot"
    assert rules.hotspot({"router": True, "ports": [53], "vendor": "Samsung Electronics"}, "10.66.1.0/24") == "Android phone hotspot"
    assert rules.hotspot({"router": True, "ports": [53], "mac": "4E:00:00:00:00:01"}, "192.168.5.0/24") == "Phone hotspot"
    assert rules.hotspot({"router": True, "ports": [80, 443], "mac": "F0:9F:C2:11:22:01"}, "192.168.20.0/24") == ""


def test_installed_copy_keeps_data_in_appdata(tmp_path, monkeypatch):
    import sys
    from secaudit import paths
    monkeypatch.delenv("SECAUDIT_DATA", raising=False)
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    monkeypatch.setattr(paths, "app_dir", lambda: tmp_path / "app")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    (tmp_path / "app").mkdir()
    assert paths.data_dir() == tmp_path / "app" / "Audit data"   # portable copy
    (tmp_path / "app" / "installed.txt").write_text("x")
    assert paths.data_dir() == tmp_path / "roaming" / "Security Audit"   # installed copy


def test_imac_with_airplay_is_not_a_speaker():
    from secaudit.collect.lan import guess_kind
    from secaudit.collect.identify import apple_kind
    airplay = "Apple _airplay _raop _companion-link"
    assert guess_kind([], "Mikes-iMac", False, airplay) == "Mac"
    assert guess_kind([5000, 7000], "Office", False, airplay + " iMac21,1") == "Mac"
    assert guess_kind([], "Lounge", False, airplay + " AudioAccessory5,1") == "Speaker"
    assert guess_kind([], "Lounge", False, airplay + " AppleTV14,1") == "TV or media player"
    assert guess_kind([], "Studio", False, airplay + " _rfb _smb") == "Mac"
    assert guess_kind([], "Kitchen", False, "Sonos _raop _spotify-connect") == "Speaker"
    assert apple_kind("MacBookPro18,3") == "Mac" and apple_kind("Mac14,2") == "Mac" and apple_kind("") == ""


def test_known_holes_and_old_name_lookups():
    from secaudit import rules
    from secaudit.collect import vulns
    from secaudit.scanner import merge_heard
    cam = {"ip": "192.168.1.20", "mac": "", "name": "Front camera", "ports": [80, 22], "kind": "Camera",
           "services": {"80": {"server": "lighttpd/1.4.35"}, "22": {"greeting": "SSH-2.0-OpenSSH_7.4p1 Debian-10"}}}
    pc = {"ip": "192.168.1.30", "mac": "", "name": "RECEPTION", "ports": [445], "kind": "Windows PC", "services": {}}
    lan = {"range": "192.168.1.0/24", "devices": [cam, pc]}
    vulns_found = {d["ip"]: vulns.find_software(d) for d in lan["devices"]}
    for d in lan["devices"]:
        d["software"] = vulns_found[d["ip"]]
    light, ssh = cam["software"][0]["key"], cam["software"][1]["key"]
    lan["holes"] = {"looked_up": 2, "failed": 0, "software": {
        light: {"count": 3, "worst": 9.8, "exploited": 1, "top": [{"id": "CVE-2018-19052", "score": 9.8, "exploited": True, "about": "x"}]},
        ssh: {"count": 40, "worst": 9.8, "exploited": 0, "top": []}}}
    new = merge_heard(lan, {"192.168.1.30": {"llmnr": ["fileserver"]},
                            "192.168.1.44": {"mdns_name": ["Lounge"], "mdns_services": ["_raop", "_sonos"]},
                            "10.0.0.9": {"llmnr": ["x"]}}, "192.168.1.10")
    assert new == 1 and lan["devices"][-1]["kind"] == "Speaker"
    net = rules.analyse_network({}, lan, {}, None)
    titles = {f["title"]: f["sev"] for f in net["findings"]}
    assert titles["lighttpd web server 1.4.35 on Front camera has 3 known security holes"] == "high"
    assert titles["OpenSSH 7.4 on Front camera has 40 known security holes"] == "low"  # Debian build
    assert titles["RECEPTION asks the whole network for names it can't find"] == "medium"
    assert net["listen"] is None and net["holes"]["looked_up"] == 2
    devs = {d["ip"]: d for d in rules.lan_devices(lan)}
    assert devs["192.168.1.20"]["status"] == "high" and devs["192.168.1.20"]["holes"][0]["tone"] == "bad"
    assert devs["192.168.1.30"]["heard"][0]["label"].startswith("Asks everyone")
    assert devs["192.168.1.44"]["last_seen"] == "Heard on the network"
    pcfacts = {"os": {"computer": "PC1"}, "name_lookup": {"llmnr_policy": None, "netbios": [{"option": 0}]}}
    assert any(f["kind"] == "old_name_lookup" for f in rules.analyse_pc(pcfacts)["findings"])
    pcfacts["name_lookup"] = {"llmnr_policy": 0, "netbios": [{"option": 2}]}
    assert not any(f["kind"] == "old_name_lookup" for f in rules.analyse_pc(pcfacts)["findings"])


def test_known_holes_version_ranges():
    from secaudit.collect.vulns import affects
    cve = lambda **m: {"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, **m}]}]}]}  # noqa: E731
    ssh = "openbsd:openssh"
    assert affects(cve(criteria="cpe:2.3:a:openbsd:openssh:*:*:*", versionEndExcluding="9.3p2"), ssh, "7.4")
    assert not affects(cve(criteria="cpe:2.3:a:openbsd:openssh:*:*:*", versionEndExcluding="7.4"), ssh, "7.4")
    assert affects(cve(criteria="cpe:2.3:a:openbsd:openssh:*:*:*", versionStartIncluding="7.0", versionEndIncluding="7.4"), ssh, "7.4")
    assert not affects(cve(criteria="cpe:2.3:a:openbsd:openssh:*:*:*", versionStartIncluding="8.5"), ssh, "7.4")
    assert affects(cve(criteria="cpe:2.3:a:openbsd:openssh:7.4:p1:*"), ssh, "7.4")
    assert not affects(cve(criteria="cpe:2.3:a:openbsd:openssh:2.1:*:*"), ssh, "7.4")
    assert not affects(cve(criteria="cpe:2.3:a:openbsd:openssh:*:*:*"), ssh, "7.4")  # no version given at all
    assert affects(cve(criteria="cpe:2.3:a:thekelleys:dnsmasq:*:*:*", versionEndExcluding="2.83"), "thekelleys:dnsmasq", "2.78")
    assert not affects(cve(criteria="cpe:2.3:a:thekelleys:dnsmasq:*:*:*", versionEndExcluding="2.78"), "thekelleys:dnsmasq", "2.78")
    assert affects(cve(criteria="cpe:2.3:a:x:y:*:*:*", versionEndExcluding="1.0.1"), "x:y", "1.0rc1")
    assert not affects(cve(criteria="cpe:2.3:a:x:y:*:*:*", versionEndExcluding="1.0rc1"), "x:y", "1.0.1")


def test_pentest_findings():
    pentest = {"tested": 1, "devices": [{
        "ip": "192.168.1.70", "reachable": True,
        "open_ports": [{"port": 23, "label": "Telnet", "new": False},
                       {"port": 443, "label": "HTTPS", "new": True}],
        "risky": [{"port": 23, "label": "Telnet remote login", "why": "plain text"},
                  {"port": 3306, "label": "MySQL database", "why": "exposed"}],
        "admin_open": [{"port": 443}],
        "anon_ftp": True,
        "tls": {"443": {"cert_expired": True, "self_signed": True, "old_tls": ["TLS 1.0"]}},
        "reachable_holes": [{"name": "lighttpd", "version": "1.4.35"}],
    }]}
    k = kinds(rules.pentest_findings(pentest, {"192.168.1.70": "Front camera"}))
    assert k["plaintext_service"] == "high"   # Telnet
    assert k["exposed_database"] == "high"     # MySQL
    assert k["exposed_admin"] == "medium"
    assert k["anon_ftp"] == "high"
    assert k["weak_tls"] == "high"             # expired cert bumps it to high
    assert k["reachable_hole"] == "high"
    # every finding names the device, not the bare IP
    assert all("Front camera" in f["where"] for f in rules.pentest_findings(pentest, {"192.168.1.70": "Front camera"}))


def test_pentest_enabled_toggle(monkeypatch, tmp_path):
    from secaudit import paths
    monkeypatch.delenv("SECAUDIT_PENTEST", raising=False)
    monkeypatch.setenv("SECAUDIT_DATA", str(tmp_path))
    assert paths.pentest_enabled() is False
    monkeypatch.setenv("SECAUDIT_PENTEST", "1")
    assert paths.pentest_enabled() is True
    monkeypatch.delenv("SECAUDIT_PENTEST", raising=False)
    (tmp_path / "pentest.enabled").write_text("x")
    assert paths.pentest_enabled() is True
