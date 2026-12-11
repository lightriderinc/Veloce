"""Operating-system scheduler for qSearch scans that run while Veloce is closed.

  Windows  Task Scheduler task \\Lightrider\\Veloce qSearch (registered from XML:
           runs as the signed-in user, low priority, no console window,
           catches up after sleep, never two at once). With "wake" a second
           task, \\Lightrider\\Veloce qSearch (wake), has the same times and
           wakes the computer, only when it is plugged in.
  Linux    systemd user timer veloce-qsearch.timer
  macOS    launchd agent com.lightrider.veloce-qsearch

Each run executes `<Veloce> --scan-once`: one scan, history, deliveries, exit.
"""

from __future__ import annotations

import datetime as _dt
import os
import platform
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple

TASK_NAME = "\\Lightrider\\Veloce qSearch"
# Wakes a sleeping computer at the scan times, only on AC power. A separate
# task because Task Scheduler's power conditions apply to the whole task:
# the main task must keep running on battery.
WAKE_TASK_NAME = "\\Lightrider\\Veloce qSearch (wake)"
SYSTEMD_UNIT = "veloce-qsearch"
LAUNCHD_LABEL = "com.lightrider.veloce-qsearch"

# The interval is any number of seconds the qSearch page accepts (15 minutes
# to 366 days). Task Scheduler repeats a trigger at most every 31 days; a
# longer schedule is checked daily and the scan runs once it is due
# (veloce_desktop.py --scan-once).
MIN_INTERVAL = 15 * 60
MAX_INTERVAL = 366 * 86400
MAX_REPEAT = 31 * 86400
# Presets of earlier versions ("30m" ...), read from old settings only.
LEGACY_INTERVALS = {"30m": 1800, "1h": 3600, "4h": 14400, "12h": 43200, "daily": 86400}


def check_interval(seconds: int) -> int:
    if isinstance(seconds, bool) or not isinstance(seconds, int) or not MIN_INTERVAL <= seconds <= MAX_INTERVAL:
        raise ValueError("The interval must be between 15 minutes and 366 days")
    return seconds


def trigger_seconds(seconds: int) -> int:
    """How often the operating system starts the task."""
    return seconds if seconds <= MAX_REPEAT else 86400


def iso_duration(seconds: int) -> str:
    days, rest = divmod(int(seconds), 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    time_part = (f"{hours}H" if hours else "") + (f"{minutes}M" if minutes else "")
    return "P" + (f"{days}D" if days else "") + (f"T{time_part}" if time_part else "") if (days or time_part) else "PT1M"

Runner = Callable[[List[str]], Tuple[int, str]]


def _run(cmd: List[str]) -> Tuple[int, str]:
    kwargs = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {}
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False, **kwargs)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return done.returncode, (done.stdout + done.stderr).strip()


def scan_command(script: Optional[Path] = None) -> List[str]:
    """The command a scheduled run executes."""
    if getattr(sys, "frozen", False):
        return [sys.executable, "--scan-once"]
    python = Path(sys.executable)
    if os.name == "nt":
        windowless = python.with_name("pythonw.exe")
        if windowless.is_file():
            python = windowless
    script = script or Path(__file__).resolve().parent.parent / "veloce_desktop.py"
    return [str(python), str(script), "--scan-once"]


def _xml(text: str) -> str:
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def windows_task_xml(command: Sequence[str], interval: int, user: Optional[str] = None,
                     now: Optional[_dt.datetime] = None, wake: bool = False) -> str:
    """The main task, or with wake=True the wake task: same trigger, wakes
    the computer, starts only on AC power, does not catch up (the main task
    does)."""
    repeat = trigger_seconds(check_interval(interval))
    now = now or _dt.datetime.now()
    start = (now + _dt.timedelta(seconds=repeat)).replace(microsecond=0)
    user = user or (
        f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', '')}".strip("\\") or None)
    arguments = subprocess.list2cmdline(list(command[1:]))
    workdir = str(Path(command[0]).parent)
    user_line = f"      <UserId>{_xml(user)}</UserId>\n" if user else ""
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        "  <RegistrationInfo>\n"
        "    <Author>Lightrider Veloce</Author>\n"
        "    <Description>Veloce qSearch cryptographic discovery: scans this computer and writes "
        "a dated CBOM report, also while Veloce Desktop is closed."
        f"{' This task wakes the computer for the scan when it is plugged in.' if wake else ''}</Description>\n"
        f"    <URI>{_xml(WAKE_TASK_NAME if wake else TASK_NAME)}</URI>\n"
        "  </RegistrationInfo>\n"
        "  <Triggers>\n"
        "    <TimeTrigger>\n"
        "      <Repetition>\n"
        f"        <Interval>{iso_duration(repeat)}</Interval>\n"
        "        <StopAtDurationEnd>false</StopAtDurationEnd>\n"
        "      </Repetition>\n"
        f"      <StartBoundary>{start.isoformat()}</StartBoundary>\n"
        "      <Enabled>true</Enabled>\n"
        "    </TimeTrigger>\n"
        "  </Triggers>\n"
        "  <Principals>\n"
        '    <Principal id="Author">\n'
        f"{user_line}"
        "      <LogonType>InteractiveToken</LogonType>\n"
        "      <RunLevel>LeastPrivilege</RunLevel>\n"
        "    </Principal>\n"
        "  </Principals>\n"
        "  <Settings>\n"
        "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n"
        f"    <DisallowStartIfOnBatteries>{'true' if wake else 'false'}</DisallowStartIfOnBatteries>\n"
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
        "    <AllowHardTerminate>true</AllowHardTerminate>\n"
        f"    <StartWhenAvailable>{'false' if wake else 'true'}</StartWhenAvailable>\n"
        "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n"
        "    <IdleSettings>\n"
        "      <StopOnIdleEnd>false</StopOnIdleEnd>\n"
        "      <RestartOnIdle>false</RestartOnIdle>\n"
        "    </IdleSettings>\n"
        "    <AllowStartOnDemand>true</AllowStartOnDemand>\n"
        "    <Enabled>true</Enabled>\n"
        "    <Hidden>false</Hidden>\n"
        "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n"
        f"    <WakeToRun>{'true' if wake else 'false'}</WakeToRun>\n"
        "    <ExecutionTimeLimit>PT4H</ExecutionTimeLimit>\n"
        "    <Priority>7</Priority>\n"
        "  </Settings>\n"
        '  <Actions Context="Author">\n'
        "    <Exec>\n"
        f"      <Command>{_xml(command[0])}</Command>\n"
        f"      <Arguments>{_xml(arguments)}</Arguments>\n"
        f"      <WorkingDirectory>{_xml(workdir)}</WorkingDirectory>\n"
        "    </Exec>\n"
        "  </Actions>\n"
        "</Task>\n"
    )


@dataclass
class TaskStatus:
    supported: bool
    registered: bool
    interval: Optional[int] = None  # seconds
    detail: str = ""
    mechanism: str = ""
    log: List[str] = field(default_factory=list)
    start_unix: int = 0          # first scheduled run; later runs every interval
    command: List[str] = field(default_factory=list)
    wake: bool = False           # the wake task is registered too

    def to_dict(self) -> dict:
        return {"supported": self.supported, "registered": self.registered, "interval": self.interval,
                "detail": self.detail, "mechanism": self.mechanism, "start_unix": self.start_unix,
                "command": self.command, "wake": self.wake}


class OsScheduler:
    def __init__(self, state_dir: Path, system: Optional[str] = None, runner: Runner = _run,
                 command: Optional[List[str]] = None, home: Optional[Path] = None):
        self.state_dir = Path(state_dir)
        self.system = system or platform.system()
        self.runner = runner
        self.command = command or scan_command()
        self.home = Path(home) if home else Path.home()

    @property
    def mechanism(self) -> str:
        return {"Windows": "Windows Task Scheduler", "Linux": "systemd user timer",
                "Darwin": "launchd agent"}.get(self.system, "")

    @property
    def supports_wake(self) -> bool:
        """Only Task Scheduler wakes a computer for a user's task; launchd
        and systemd user timers need administrator rights for it."""
        return self.system == "Windows"

    def install(self, interval: int, wake: bool = False) -> TaskStatus:
        status = self._install(check_interval(interval), wake and self.supports_wake)
        if status.registered:
            status.start_unix = int(time.time()) + trigger_seconds(interval)
            status.command = list(self.command)
        return status

    def _install(self, interval: int, wake: bool = False) -> TaskStatus:
        if self.system == "Windows":
            self.state_dir.mkdir(parents=True, exist_ok=True)
            # Both tasks from one clock reading: the wake task fires at the
            # main task's times. schtasks reads task XML as UTF-16.
            now = _dt.datetime.now()
            if not wake:
                self._delete_wake_task()
            xml_path = self.state_dir / "veloce-qsearch-task.xml"
            xml_path.write_text(windows_task_xml(self.command, interval, now=now), encoding="utf-16")
            code, out = self.runner(["schtasks", "/Create", "/TN", TASK_NAME, "/XML", str(xml_path), "/F"])
            if code != 0:
                return TaskStatus(True, False, interval, f"Task Scheduler refused the task: {out}", self.mechanism)
            if not wake:
                return TaskStatus(True, True, interval, "Registered in Windows Task Scheduler", self.mechanism)
            wake_path = self.state_dir / "veloce-qsearch-wake-task.xml"
            wake_path.write_text(windows_task_xml(self.command, interval, now=now, wake=True), encoding="utf-16")
            code, out = self.runner(["schtasks", "/Create", "/TN", WAKE_TASK_NAME, "/XML", str(wake_path), "/F"])
            if code != 0:  # the scans still run while the computer is awake
                return TaskStatus(True, True, interval, f"Registered in Windows Task Scheduler; "
                                  f"the wake task was refused: {out}", self.mechanism)
            return TaskStatus(True, True, interval, "Registered in Windows Task Scheduler, "
                              "wakes the computer when plugged in", self.mechanism, wake=True)
        if self.system == "Linux":
            unit_dir = self.home / ".config" / "systemd" / "user"
            unit_dir.mkdir(parents=True, exist_ok=True)
            seconds = interval
            (unit_dir / f"{SYSTEMD_UNIT}.service").write_text(
                "[Unit]\nDescription=Veloce qSearch scheduled discovery\n\n"
                f"[Service]\nType=oneshot\nExecStart={' '.join(shlex.quote(c) for c in self.command)}\n"
                "Nice=10\nIOSchedulingClass=idle\n", encoding="utf-8")
            (unit_dir / f"{SYSTEMD_UNIT}.timer").write_text(
                "[Unit]\nDescription=Run Veloce qSearch on a schedule\n\n"
                f"[Timer]\nOnActiveSec={seconds}s\nOnUnitActiveSec={seconds}s\nPersistent=true\n\n"
                "[Install]\nWantedBy=timers.target\n", encoding="utf-8")
            for cmd in (["systemctl", "--user", "daemon-reload"],
                        ["systemctl", "--user", "enable", "--now", f"{SYSTEMD_UNIT}.timer"],
                        ["systemctl", "--user", "restart", f"{SYSTEMD_UNIT}.timer"]):
                code, out = self.runner(cmd)
                if code != 0:
                    return TaskStatus(True, False, interval, f"{' '.join(cmd)} failed: {out}", self.mechanism)
            return TaskStatus(True, True, interval, "Registered as a systemd user timer", self.mechanism)
        if self.system == "Darwin":
            agent = self.home / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"
            agent.parent.mkdir(parents=True, exist_ok=True)
            args = "".join(f"    <string>{_xml(c)}</string>\n" for c in self.command)
            agent.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                '<plist version="1.0">\n<dict>\n'
                f"  <key>Label</key>\n  <string>{LAUNCHD_LABEL}</string>\n"
                f"  <key>ProgramArguments</key>\n  <array>\n{args}  </array>\n"
                f"  <key>StartInterval</key>\n  <integer>{interval}</integer>\n"
                "  <key>ProcessType</key>\n  <string>Background</string>\n"
                "  <key>LowPriorityIO</key>\n  <true/>\n"
                "</dict>\n</plist>\n", encoding="utf-8")
            uid = os.getuid() if hasattr(os, "getuid") else 501
            self.runner(["launchctl", "bootout", f"gui/{uid}/{LAUNCHD_LABEL}"])
            code, out = self.runner(["launchctl", "bootstrap", f"gui/{uid}", str(agent)])
            if code != 0:
                return TaskStatus(True, False, interval, f"launchctl refused the agent: {out}", self.mechanism)
            return TaskStatus(True, True, interval, "Registered as a launchd agent", self.mechanism)
        if self.system == "disabled":
            return TaskStatus(False, False, interval, "Background task turned off (VELOCE_BACKGROUND_TASK=0)")
        return TaskStatus(False, False, interval, f"No background scheduler support on {self.system}")

    def _delete_wake_task(self) -> None:
        self.runner(["schtasks", "/Delete", "/TN", WAKE_TASK_NAME, "/F"])

    def remove(self) -> TaskStatus:
        if self.system == "Windows":
            self._delete_wake_task()
            code, out = self.runner(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
            gone = code == 0 or "cannot find" in out.lower() or "does not exist" in out.lower()
            return TaskStatus(True, not gone, None, "Removed from Task Scheduler" if gone else out, self.mechanism)
        if self.system == "Linux":
            self.runner(["systemctl", "--user", "disable", "--now", f"{SYSTEMD_UNIT}.timer"])
            unit_dir = self.home / ".config" / "systemd" / "user"
            for name in (f"{SYSTEMD_UNIT}.timer", f"{SYSTEMD_UNIT}.service"):
                (unit_dir / name).unlink(missing_ok=True)
            self.runner(["systemctl", "--user", "daemon-reload"])
            return TaskStatus(True, False, None, "Timer removed", self.mechanism)
        if self.system == "Darwin":
            uid = os.getuid() if hasattr(os, "getuid") else 501
            self.runner(["launchctl", "bootout", f"gui/{uid}/{LAUNCHD_LABEL}"])
            (self.home / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist").unlink(missing_ok=True)
            return TaskStatus(True, False, None, "Agent removed", self.mechanism)
        return TaskStatus(False, False, None, f"No background scheduler support on {self.system}")

    def is_registered(self, wake: bool = False) -> bool:
        if self.system == "Windows":
            return self.runner(["schtasks", "/Query", "/TN", TASK_NAME])[0] == 0 and (
                not wake or self.runner(["schtasks", "/Query", "/TN", WAKE_TASK_NAME])[0] == 0)
        if self.system == "Linux":
            return (self.home / ".config" / "systemd" / "user" / f"{SYSTEMD_UNIT}.timer").is_file()
        if self.system == "Darwin":
            return (self.home / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist").is_file()
        return False
