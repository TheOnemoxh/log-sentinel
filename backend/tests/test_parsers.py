from datetime import UTC, datetime

import pytest

from sentinel.parsers import parse_line
from sentinel.parsers.syslog import parse_syslog

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("line", "action", "outcome", "user", "ip"),
    [
        (
            "Dec 17 06:00:01 b sshd[1]: Failed password for root from 203.0.113.7 port 2 ssh2",
            "ssh_login",
            "failure",
            "root",
            "203.0.113.7",
        ),
        (
            "Dec 17 06:00:01 b sshd[1]: Failed password for invalid user admin from 203.0.113.7 port 2 ssh2",
            "ssh_login",
            "failure",
            "admin",
            "203.0.113.7",
        ),
        (
            "Dec 17 06:00:01 b sshd[1]: Failed publickey for git from 2001:db8::1 port 2 ssh2",
            "ssh_login",
            "failure",
            "git",
            "2001:db8::1",
        ),
        (
            "Dec 17 06:00:01 b sshd[1]: Accepted publickey for alice from 10.0.0.5 port 5 ssh2: ED25519 SHA256:x",
            "ssh_login",
            "success",
            "alice",
            "10.0.0.5",
        ),
        (
            "Dec 17 06:00:01 b sshd[1]: Invalid user oracle from 192.0.2.4 port 22",
            "ssh_invalid_user",
            "failure",
            "oracle",
            "192.0.2.4",
        ),
        (
            "Dec 17 06:00:01 b sshd[1]: error: maximum authentication attempts exceeded for root from 192.0.2.4 port 22 ssh2 [preauth]",
            "ssh_max_auth_exceeded",
            "failure",
            "root",
            "192.0.2.4",
        ),
        (
            "Dec 17 06:00:01 b sshd[1]: Connection closed by authenticating user root 192.0.2.4 port 22 [preauth]",
            "ssh_disconnect",
            "unknown",
            "root",
            "192.0.2.4",
        ),
        (
            "Dec 17 06:00:01 b sshd[1]: Server listening on 0.0.0.0 port 22.",
            "ssh_other",
            "unknown",
            None,
            None,
        ),
    ],
)
def test_sshd(line, action, outcome, user, ip):
    e = parse_line(line, "auth", now=NOW)
    assert (e.source, e.action, e.outcome, e.user, e.src_ip) == ("sshd", action, outcome, user, ip)
    assert e.host == "b"
    assert e.ts == datetime(2026, 12, 17, 6, 0, 1, tzinfo=UTC)


def test_sudo_command_and_failures():
    ok = parse_line(
        "Dec 17 06:00:01 h sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
        "auth",
        now=NOW,
    )
    assert (ok.action, ok.outcome, ok.user) == ("sudo_command", "success", "alice")
    assert ok.fields["process.command_line"] == "/usr/bin/id"
    assert ok.fields["sudo.target_user"] == "root"
    bad = parse_line(
        "Dec 17 06:00:01 h sudo:      bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
        "auth",
        now=NOW,
    )
    assert (bad.action, bad.outcome, bad.fields["sudo.failed_attempts"]) == (
        "sudo_auth",
        "failure",
        3,
    )
    pam = parse_line(
        "Dec 17 06:00:01 h sudo: pam_unix(sudo:auth): authentication failure; logname=bob uid=1001 euid=0 tty=/dev/pts/1 ruser=bob rhost=  user=bob",
        "auth",
        now=NOW,
    )
    assert (pam.action, pam.user) == ("sudo_auth", "bob")
    other = parse_line(
        "Dec 17 06:00:01 h sudo: pam_unix(sudo:session): session opened for user root",
        "auth",
        now=NOW,
    )
    assert other.action == "sudo_other"


@pytest.mark.parametrize(
    ("line", "action", "field", "value"),
    [
        (
            "Dec 17 06:00:01 h useradd[9]: new user: name=x, UID=1002, GID=1002, home=/home/x",
            "user_created",
            "target.user",
            "x",
        ),
        (
            "Dec 17 06:00:01 h groupadd[9]: new group: name=ops, GID=1003",
            "group_created",
            "target.group",
            "ops",
        ),
        (
            "Dec 17 06:00:01 h usermod[9]: add 'x' to group 'sudo'",
            "user_added_to_group",
            "target.group",
            "sudo",
        ),
        ("Dec 17 06:00:01 h userdel[9]: delete user 'x'", "user_deleted", "target.user", "x"),
        (
            "Dec 17 06:00:01 h useradd[9]: something else",
            "account_other",
            "process.name",
            "useradd",
        ),
        (
            "Dec 17 06:00:01 h CRON[9]: (root) CMD (run-parts /etc/cron.hourly)",
            "cron_exec",
            "process.command_line",
            "run-parts /etc/cron.hourly",
        ),
        (
            "Dec 17 06:00:01 h crontab[9]: (root) REPLACE (root)",
            "crontab_modified",
            "cron.operation",
            "REPLACE",
        ),
        (
            "Dec 17 06:00:01 h crontab[9]: (root) BEGIN EDIT (root)",
            "crontab_edit",
            "cron.operation",
            "BEGIN EDIT",
        ),
        (
            "Dec 17 06:00:01 h CRON[9]: (CRON) info (No MTA installed)",
            "cron_other",
            "process.name",
            "CRON",
        ),
        (
            "Dec 17 06:00:01 h bash: HISTORY: PID=7 UID=1000 ls -la",
            "command_exec",
            "process.command_line",
            "ls -la",
        ),
        ("Dec 17 06:00:01 h bash: something", "shell_other", "process.name", "bash"),
        ("Dec 17 06:00:01 h kernel: eth0 link up", "syslog_message", "process.name", "kernel"),
    ],
)
def test_system_programs(line, action, field, value):
    e = parse_line(line, "auth", now=NOW)
    assert e.action == action
    assert e.fields[field] == value


def test_nginx_combined_decodes_url():
    line = '203.0.113.9 - bob [17/Dec/2026:06:00:01 +0000] "GET /a?id=1%27%20OR%201=1-- HTTP/1.1" 404 12 "https://x/" "sqlmap/1.8"'
    e = parse_line(line, "nginx", host="web")
    assert (e.source, e.category, e.outcome, e.src_ip, e.user, e.host) == (
        "nginx",
        "web",
        "failure",
        "203.0.113.9",
        "bob",
        "web",
    )
    assert e.fields["http.url"] == "/a?id=1' OR 1=1--"
    assert e.fields["http.path"] == "/a"
    assert e.fields["http.status"] == 404
    assert e.fields["http.user_agent"] == "sqlmap/1.8"
    assert e.fields["http.referer"] == "https://x/"


def test_nginx_without_referer_and_bytes_dash():
    e = parse_line('10.0.0.1 - - [17/Dec/2026:06:00:01 +0000] "HEAD / HTTP/1.1" 304 -', "nginx")
    assert e.outcome == "success"
    assert e.fields["http.bytes"] == 0
    assert e.fields["http.user_agent"] is None


def test_unparseable_lines_are_kept():
    for line, kind in (
        ("garbage", "auth"),
        ("also garbage", "nginx"),
        ('1.2.3.4 - - [99/Foo/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1', "nginx"),
    ):
        e = parse_line(line, kind, now=NOW)
        assert e.action == "unparsed"
        assert e.message == line
        assert e.ts == NOW


def test_syslog_formats():
    r5424 = parse_syslog("<34>1 2026-12-17T06:00:01.123Z mymachine su - ID47 - 'su root' failed")
    assert r5424 is not None
    assert (r5424.program, r5424.facility, r5424.severity, r5424.host) == ("su", 4, 2, "mymachine")
    sd = parse_syslog('<165>1 2026-12-17T06:00:01Z h app 1 ID1 [exampleSDID@32473 iut="3"] hello')
    assert sd is not None and sd.message == "hello" and sd.pid == 1
    iso = parse_syslog(
        "2026-12-17T06:00:01+00:00 web-1 sshd[44]: Accepted password for a from 10.0.0.1 port 1 ssh2"
    )
    assert iso is not None and iso.program == "sshd" and iso.pid == 44
    assert parse_syslog("not syslog at all") is None


def test_bsd_timestamp_rolls_back_a_year_in_january():
    rec = parse_syslog("Dec 31 23:59:59 h prog: x", now=datetime(2027, 1, 1, 0, 1, tzinfo=UTC))
    assert rec is not None and rec.ts.year == 2026


def test_event_get_and_round_trip():
    e = parse_line(
        "Dec 17 06:00:01 b sshd[1]: Failed password for root from 203.0.113.7 port 2 ssh2",
        "auth",
        now=NOW,
    )
    assert e.get("src_ip") == "203.0.113.7"
    assert e.get("auth.method") == "password"
    assert e.get("ts") == e.ts.isoformat()
    from sentinel.events import Event

    again = Event.from_dict(e.as_dict())
    assert again.as_dict() == e.as_dict()
