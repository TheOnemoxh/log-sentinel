"""Program-specific parsers for Linux auth/system logs (sshd, sudo, useradd, cron, ...)."""

import re
from collections.abc import Callable
from typing import Any

from sentinel.events import Event
from sentinel.parsers.syslog import SyslogRecord

_IP = r"(?P<ip>[0-9a-fA-F:.]+)"

# sshd logs the user name exactly as the client sent it, so it can contain " from <ip> port
# <n>". Patterns are anchored at the end and take the user greedily: the *last* "from <ip>
# port <n>" is the one sshd wrote, and a crafted user name cannot spoof the source address.
_TAIL = r"(?: ssh2)?(?:: .*)?(?: \[preauth\])?\s*$"
_SSH_FAILED = re.compile(
    rf"^Failed (?P<method>password|publickey|keyboard-interactive/pam) for "
    rf"(?P<invalid>invalid user )?(?P<user>.*) from {_IP} port (?P<port>\d+){_TAIL}"
)
_SSH_ACCEPTED = re.compile(
    rf"^Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    rf"from {_IP} port (?P<port>\d+){_TAIL}"
)
_SSH_INVALID = re.compile(rf"^Invalid user (?P<user>.*) from {_IP}(?: port (?P<port>\d+))?{_TAIL}")
_SSH_MAX_AUTH = re.compile(
    rf"^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?"
    rf"(?P<user>.*) from {_IP}(?: port \d+)?{_TAIL}"
)
_SSH_DISCONNECT = re.compile(
    r"^(?:Disconnected from|Connection closed by)"
    r"(?: (?:invalid|authenticating) user (?P<user>.*))?"
    rf" {_IP} port (?P<port>\d+){_TAIL}"
)

_SUDO_CMD = re.compile(
    r"^\s*(?P<user>\S+) : (?:(?P<failed>\d+) incorrect password attempts? ; )?"
    r"TTY=(?P<tty>\S+) ; PWD=(?P<pwd>.*?) ; USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$"
)
_PAM_FAIL = re.compile(
    r"pam_unix\((?P<svc>[\w-]+):auth\): authentication failure;.*?"
    r"(?:rhost=(?P<rhost>\S*))?\s*(?:user=(?P<user>\S+))?$"
)
_USERADD = re.compile(r"new user: name=(?P<name>[^,\s]+), UID=(?P<uid>\d+)")
_GROUPADD = re.compile(r"new group: name=(?P<name>[^,\s]+)")
_USERMOD_GROUP = re.compile(r"add '(?P<name>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")
_USERDEL = re.compile(r"delete user '(?P<name>[^']+)'")
_CRON_CMD = re.compile(r"\((?P<user>[^)]+)\) CMD \((?P<cmd>.*)\)\s*$")
_CRONTAB = re.compile(
    r"\((?P<user>[^)]+)\) (?P<op>REPLACE|BEGIN EDIT|END EDIT|DELETE) \((?P<who>[^)]+)\)"
)
# Shell history shipped with `PROMPT_COMMAND='logger -t bash "HISTORY: PID=$$ UID=$UID $cmd"'`.
_HISTORY = re.compile(r"HISTORY: PID=(?P<pid>\d+) UID=(?P<uid>\d+) (?P<cmd>.*)$")


def _event(rec: SyslogRecord, source: str, category: str, action: str, **kw: Any) -> Event:
    fields: dict[str, Any] = {"process.name": rec.program}
    if rec.pid is not None:
        fields["process.pid"] = rec.pid
    fields.update(kw.pop("fields", {}))
    return Event(
        ts=rec.ts,
        host=rec.host,
        source=source,
        category=category,
        action=action,
        message=rec.message,
        fields=fields,
        **kw,
    )


def parse_sshd(rec: SyslogRecord) -> Event:
    msg = rec.message
    if m := _SSH_FAILED.search(msg):
        return _event(
            rec,
            "sshd",
            "authentication",
            "ssh_login",
            outcome="failure",
            user=m["user"] or None,
            src_ip=m["ip"],
            fields={
                "auth.method": m["method"],
                "user.invalid": bool(m["invalid"]),
                "source.port": int(m["port"]),
            },
        )
    if m := _SSH_ACCEPTED.search(msg):
        return _event(
            rec,
            "sshd",
            "authentication",
            "ssh_login",
            outcome="success",
            user=m["user"],
            src_ip=m["ip"],
            fields={"auth.method": m["method"], "source.port": int(m["port"])},
        )
    if m := _SSH_INVALID.search(msg):
        return _event(
            rec,
            "sshd",
            "authentication",
            "ssh_invalid_user",
            outcome="failure",
            user=m["user"] or None,
            src_ip=m["ip"],
            fields={"user.invalid": True},
        )
    if m := _SSH_MAX_AUTH.search(msg):
        return _event(
            rec,
            "sshd",
            "authentication",
            "ssh_max_auth_exceeded",
            outcome="failure",
            user=m["user"],
            src_ip=m["ip"],
        )
    if m := _SSH_DISCONNECT.search(msg):
        return _event(
            rec, "sshd", "authentication", "ssh_disconnect", user=m["user"], src_ip=m["ip"]
        )
    return _event(rec, "sshd", "authentication", "ssh_other")


def parse_sudo(rec: SyslogRecord) -> Event:
    msg = rec.message
    if m := _SUDO_CMD.match(msg):
        failed = int(m["failed"]) if m["failed"] else 0
        return _event(
            rec,
            "sudo",
            "privilege",
            "sudo_auth" if failed else "sudo_command",
            outcome="failure" if failed else "success",
            user=m["user"],
            fields={
                "sudo.target_user": m["target"],
                "process.command_line": m["cmd"],
                "sudo.tty": m["tty"],
                "sudo.failed_attempts": failed,
            },
        )
    if m := _PAM_FAIL.search(msg):
        return _event(rec, "sudo", "privilege", "sudo_auth", outcome="failure", user=m["user"])
    return _event(rec, "sudo", "privilege", "sudo_other")


def parse_account(rec: SyslogRecord) -> Event:
    msg = rec.message
    if m := _USERADD.search(msg):
        return _event(
            rec,
            "account",
            "account",
            "user_created",
            outcome="success",
            fields={"target.user": m["name"], "target.uid": int(m["uid"])},
        )
    if m := _GROUPADD.search(msg):
        return _event(
            rec,
            "account",
            "account",
            "group_created",
            outcome="success",
            fields={"target.group": m["name"]},
        )
    if m := _USERMOD_GROUP.search(msg):
        return _event(
            rec,
            "account",
            "account",
            "user_added_to_group",
            outcome="success",
            fields={"target.user": m["name"], "target.group": m["group"]},
        )
    if m := _USERDEL.search(msg):
        return _event(
            rec,
            "account",
            "account",
            "user_deleted",
            outcome="success",
            fields={"target.user": m["name"]},
        )
    return _event(rec, "account", "account", "account_other")


def parse_cron(rec: SyslogRecord) -> Event:
    msg = rec.message
    if m := _CRONTAB.search(msg):
        action = "crontab_modified" if m["op"] in ("REPLACE", "DELETE") else "crontab_edit"
        return _event(
            rec,
            "cron",
            "scheduled_task",
            action,
            outcome="success",
            user=m["user"],
            fields={"cron.operation": m["op"]},
        )
    if m := _CRON_CMD.search(msg):
        return _event(
            rec,
            "cron",
            "scheduled_task",
            "cron_exec",
            outcome="success",
            user=m["user"],
            fields={"process.command_line": m["cmd"]},
        )
    return _event(rec, "cron", "scheduled_task", "cron_other")


def parse_shell(rec: SyslogRecord) -> Event:
    if m := _HISTORY.search(rec.message):
        uid = int(m["uid"])
        return _event(
            rec,
            "shell",
            "process",
            "command_exec",
            outcome="success",
            user="root" if uid == 0 else None,
            fields={"process.command_line": m["cmd"], "user.uid": uid},
        )
    return _event(rec, "shell", "process", "shell_other")


PROGRAM_PARSERS: dict[str, Callable[[SyslogRecord], Event]] = {
    "sshd": parse_sshd,
    "sudo": parse_sudo,
    "useradd": parse_account,
    "groupadd": parse_account,
    "usermod": parse_account,
    "userdel": parse_account,
    "gpasswd": parse_account,
    "CRON": parse_cron,
    "cron": parse_cron,
    "crond": parse_cron,
    "crontab": parse_cron,
    "bash": parse_shell,
}


def parse_record(rec: SyslogRecord) -> Event:
    parser = PROGRAM_PARSERS.get(rec.program)
    if parser is None:
        return Event(
            ts=rec.ts,
            host=rec.host,
            source="syslog",
            category="other",
            action="syslog_message",
            message=rec.message,
            fields={"process.name": rec.program},
        )
    return parser(rec)
