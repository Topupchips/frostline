import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from frostline import cli, device, domain, message, model, network, people, report, secrets, signins, threats
from frostline.core import Finding

EX = Path(__file__).parent.parent / "examples"
levels = lambda fs: [f.level for f in fs]


def dns(table):
    return lambda name, kind: table.get((name, kind), [])


def test_open_port_is_found_and_closed_port_is_not():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen()
    port = s.getsockname()[1]
    assert device.is_open("127.0.0.1", port)
    s.close()
    assert not device.is_open("127.0.0.1", port)


def test_unknown_firewall_is_not_reported_as_off(monkeypatch):
    monkeypatch.setattr(device, "run", lambda c: None)
    for system in ("Darwin", "Windows", "Linux"):
        assert device.check_firewall(system).level == "info"
        assert device.check_encryption(system).level == "info"


@pytest.mark.parametrize("system,out,level", [
    ("Darwin", "Firewall is enabled. (State = 1)", "ok"), ("Darwin", "Firewall is disabled. (State = 0)", "high"),
    ("Windows", "True\nTrue\nTrue", "ok"), ("Windows", "True\nFalse\nTrue", "high"),
    ("Linux", "Status: active", "ok"), ("Linux", "Status: inactive", "high")])
def test_firewall(monkeypatch, system, out, level):
    monkeypatch.setattr(device, "run", lambda c: out)
    assert device.check_firewall(system).level == level


@pytest.mark.parametrize("spf,dmarc,want", [
    ([], [], ["high", "high"]),
    (["v=spf1 include:x -all"], ["v=DMARC1; p=reject"], ["ok", "ok"]),
    (["v=spf1 include:x ~all"], ["v=DMARC1; p=none; sp=reject"], ["ok", "medium"]),
    (["v=spf1 +all"], ["v=DMARC1; sp=reject"], ["high", "high"]),
    (["v=spf1 all"], ["v=DMARC1;p=quarantine"], ["high", "ok"]),
    (["v=spf1 -all", "v=spf1 ~all"], ["v=DMARC1; p=reject"], ["medium", "ok"])])
def test_email(spf, dmarc, want):
    assert levels(domain.check_email("a.ca", dns({("a.ca", "TXT"): spf, ("_dmarc.a.ca", "TXT"): dmarc}))) == want


def test_failed_lookup_is_not_reported_as_missing():
    def broken(*a):
        raise domain.LookupFailed("down")
    assert levels(domain.check_email("a.ca", broken)) == ["info"]
    assert levels(domain.check_lookalikes("maple.ca", broken)) == ["info"]


def test_unreachable_domain_gives_no_false_alarms():
    assert levels(domain.check_all("maple.ca", dns({}))) == ["info"]
    up = dns({("maple.ca", "NS"): ["ns1"]})
    f = domain.check_all("maple.ca", up, lambda d: ({"strict-transport-security": "x"}, 9e9))
    assert levels(f) == ["high", "high", "ok", "ok"]


def test_lookalikes():
    near = domain.lookalikes("maplesupply.ca")
    assert {"maplesupplly.ca", "mapelsupply.ca", "maplesupply.com", "map1esupply.ca"} <= set(near)
    assert "maplesupply.ca" not in near
    f = domain.check_lookalikes("maple.ca", dns({("maple.com", "NS"): ["ns1"]}))
    assert f[0].level == "medium" and "maple.com" in f[0].title


@pytest.mark.parametrize("bad", ["", "localhost", "a b.ca", "x.ca;rm", "-a.ca"])
def test_bad_domains(bad):
    with pytest.raises(ValueError):
        domain.clean(bad)


def test_clean_url():
    assert domain.clean("https://Example.CA/page") == "example.ca"


def test_website():
    f = domain.check_website("a.ca", lambda d: ({"server": "nginx/1.18.0"}, 100 * 86400), now=95 * 86400)
    assert levels(f) == ["medium", "medium", "medium"]
    f = domain.check_website("a.ca", lambda d: ({"server": "nginx", "strict-transport-security": "x"}, 100 * 86400), now=1)
    assert levels(f) == ["ok"]


def test_secrets_found_but_never_shown(tmp_path):
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    (tmp_path / "a.env").write_text(f"x=1\nKEY={key}\npassword = hunter2hunter2\n")
    (tmp_path / "ok.py").write_text("password = os.environ['X']\napi_key = ${API_KEY_NAME}\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "b.txt").write_text(key)
    f = secrets.check(str(tmp_path))
    assert len(f) == 2 and "line 2" in f[0].title
    assert key not in str(f) and "hunter2" not in str(f)


def test_signins():
    t = " ".join(x.title for x in signins.check(EX / "signins.csv"))
    assert "8 failed sign-ins" in t and "Canada and Brazil" in t


def test_spray_and_quiet_log(tmp_path):
    p = tmp_path / "s.csv"
    p.write_text("time,user,ip,result\n" + "".join(f"2026-12-01T01:0{i}:00Z,u{i},9.9.9.9,fail\n" for i in range(6)))
    assert "6 different accounts" in signins.check(p)[0].title
    p.write_text("time,user,ip,result\n2026-12-01T01:00:00Z,a,1.1.1.1,fail\n2026-12-01T01:01:00+00:00,a,1.1.1.1,success\n")
    assert levels(signins.check(p)) == ["ok"]
    p.write_text("when,user\n1,2\n")
    with pytest.raises(ValueError):
        signins.check(p)


def test_fake_invoice():
    t = " ".join(f.title for f in message.check((EX / "fake_invoice.eml").read_text(), ["maplesupply.example"]))
    for part in ("bank", "rushes", "pay-desk", "near copy", "checking with someone"):
        assert part in t


def test_normal_message_is_not_called_a_scam():
    assert levels(message.check("Hi Sam, lunch on Friday? The usual place works for me.")) == ["info"]


def test_model_can_raise_but_not_lower():
    assert message.combine("high", "info") == "high"
    assert message.combine("info", "high") == "high"
    assert message.combine("medium", "nonsense") == "medium"


@pytest.mark.parametrize("url", ["http://example.com", "https://api.openai.com", "http://192.168.1.5:11434",
                                 "http://127.0.0.1.evil.com", "http://localhost@evil.com"])
def test_only_local_models(url):
    with pytest.raises(model.ModelError):
        model.local_only(url)


@pytest.fixture
def fake_model():
    seen = {}

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            out = json.dumps({"message": {"content": seen["reply"]}}).encode()
            self.send_response(200); self.end_headers(); self.wfile.write(out)

        def log_message(self, *a):
            pass
    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    seen["url"] = f"http://127.0.0.1:{s.server_port}"
    yield seen
    s.shutdown()


def test_model_round_trip(fake_model):
    fake_model["reply"] = '{"level": "high", "reason": "New bank details."}'
    assert model.judge("pay me", url=fake_model["url"]) == ("high", "New bank details.")
    fake_model["reply"] = "Today: turn on MFA."
    assert "MFA" in model.plan([Finding("a", "high", "No MFA", "Turn it on")], url=fake_model["url"])
    assert "No MFA" in fake_model["body"]["messages"][1]["content"]
    fake_model["reply"] = "not json"
    with pytest.raises(model.ModelError):
        model.judge("x", url=fake_model["url"])


def test_model_off():
    with pytest.raises(model.ModelError):
        model.chat("a", "b", url="http://127.0.0.1:1")


def test_questions():
    f = people.check(lambda q: "n")
    assert len(f) == len(people.QUESTIONS) and all(x.fix for x in f)
    assert set(levels(people.check(lambda q: "y"))) == {"ok"}


def test_report_escapes_and_is_private(tmp_path):
    p = tmp_path / "r.html"
    report.save([Finding("a", "high", "<script>x</script>")], str(p), "<b>")
    assert "<script>x" not in p.read_text()
    if os.name == "posix":
        assert p.stat().st_mode & 0o077 == 0


def test_cli(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(device, "check_all", lambda: [Finding("ports", "ok", "fine")])
    out = tmp_path / "r.json"
    assert cli.main(["check", "--no-questions", "--signins", str(EX / "signins.csv"), "--out", str(out)]) == 1
    assert len(json.loads(out.read_text())["findings"]) == 3
    assert cli.main(["message", str(EX / "fake_invoice.eml")]) == 1
    assert "LIKELY A SCAM" in capsys.readouterr().out
    assert cli.main(["check", "--no-questions", "--domain", "nope"]) == 2


def kev(product, vendor="Acme", day="2026-12-10", ransom="Unknown"):
    return {"cveID": "CVE-2026-1", "vendorProject": vendor, "product": product, "dateAdded": day, "knownRansomwareCampaignUse": ransom}


@pytest.mark.parametrize("program,vendor,product,want", [
    ("Google Chrome", "Google", "Chrome", True), ("7-Zip 24.09 (x64)", "7-Zip", "7-Zip", True),
    ("Microsoft SharePoint Server 2019", "Microsoft", "SharePoint", True), ("Chromecast Setup", "Google", "Chrome", False),
    ("Windows Terminal", "Microsoft", "Windows", False), ("Notes", "Acme", "Multiple Products", False),
    ("libreoffice-core", "Drupal", "Core", False), ("WinRAR 7", "RARLAB", "WinRAR", True)])
def test_program_matching(program, vendor, product, want):
    assert threats.matches(program, vendor, product) is want


def test_threats():
    from datetime import date
    now = date(2026, 12, 21)
    feed = {"vulnerabilities": [kev("Chrome", "Google"), kev("WinRAR", "RARLAB", ransom="Known"), kev("Zoom", "Zoom", "2020-01-01")]}
    f = threats.check(["Google Chrome", "WinRAR 7", "Zoom"], feed, today=now)
    assert levels(f) == ["medium", "high"]
    assert levels(threats.check(["Zoom"], feed, today=now)) == ["ok"]
    assert levels(threats.check([], feed, today=now)) == ["info"]


@pytest.mark.parametrize("bad", ["8.8.8.0/24", "10.0.0.0/8", "0.0.0.0/0", "2001:db8::/120", "192.168.0.0/15"])
def test_only_small_private_networks(bad):
    with pytest.raises(ValueError):
        network.target(bad)


def test_network():
    f = network.check(network.target("192.168.1.0/29"), lambda ip, port: (ip, port) == ("192.168.1.3", 3389))
    assert levels(f) == ["high"] and "192.168.1.3" in f[0].title


def test_network_needs_permission(capsys):
    assert cli.main(["check", "--network", "192.168.1.0/24"]) == 2
    assert "--i-have-permission" in capsys.readouterr().err


def test_compare(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(device, "check_all", lambda: [Finding("a", "high", "old one")])
    r = str(tmp_path / "r.json")
    cli.main(["check", "--no-questions", "--out", r])
    monkeypatch.setattr(device, "check_all", lambda: [Finding("a", "high", "old one"), Finding("a", "high", "fresh one")])
    cli.main(["check", "--no-questions", "--compare", r, "--out", r])
    assert capsys.readouterr().out.split("New since last time:")[1].split("Saved")[0].strip() == "- fresh one"
