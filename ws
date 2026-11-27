#!/usr/bin/env python3
"""
ws v1.1 - save and restore your whole Mac workspace.

  ws save <name>            snapshot apps, browser tabs, terminals, Finder windows
  ws start <name> [--run]   restore it (--run re-runs terminal commands)
  ws list | show <name> | delete <name>
  ws diagnose               test every capture path and show raw output (use this when URLs are missing)
  ws logs [--last] [--errors] [-f]   read the log

Add -v / -vv to save/start/diagnose for more console output.
Everything is always written in full detail to ~/.workspaces/logs/ws.log
"""
import argparse
import json
import logging
import os
import platform
import re
import shlex
import subprocess
import sys
import time
import traceback
import uuid
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

VERSION = "1.1.0"
DIR = Path(os.environ.get("WS_DIR", Path.home() / ".workspaces"))
LOG_DIR = DIR / "logs"
LOG_FILE = LOG_DIR / "ws.log"
RUN_ID = uuid.uuid4().hex[:6]

CHROMIUM = ["Google Chrome", "Google Chrome Canary", "Brave Browser", "Microsoft Edge",
            "Arc", "Vivaldi", "Chromium"]
BROWSERS = ["Safari"] + CHROMIUM
UNSUPPORTED_BROWSERS = ["firefox", "opera", "orion", "zen", "duckduckgo", "tor browser"]
TERMINALS = ["Terminal", "iTerm2"]
SHELLS = {"zsh", "bash", "fish", "sh", "dash", "ksh", "tcsh"}

RS, FS, TS = "\x1e", "\x1f", "\x1d"  # record / field / title separators (never appear in titles)

log = logging.getLogger("ws")

# ================================================================= logging
USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
GREEN, YELLOW, RED, DIM, BOLD, CYAN = "32", "33", "31", "2", "1", "36"


def c(code, s):
    return f"\033[{code}m{s}\033[0m" if USE_COLOR else str(s)


class _NoResults(logging.Filter):
    """Result rows are printed live; keep them out of the stderr log stream."""
    def filter(self, record):
        return not record.getMessage().startswith("RESULT")


class _ConsoleFmt(logging.Formatter):
    COL = {"DEBUG": DIM, "INFO": CYAN, "WARNING": YELLOW, "ERROR": RED}

    def format(self, record):
        return c(self.COL.get(record.levelname, "0"), f"  [{record.levelname.lower()}] ") + record.getMessage()


def setup_logging(verbosity=0):
    log.setLevel(logging.DEBUG)
    log.handlers.clear()
    log.propagate = False
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    fh = RotatingFileHandler(LOG_FILE, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(f"%(asctime)s %(levelname)-7s [{RUN_ID}] %(message)s"))
    ch = logging.StreamHandler(sys.stderr)
    ch.setLevel([logging.WARNING, logging.INFO, logging.DEBUG][min(verbosity, 2)])
    ch.setFormatter(_ConsoleFmt())
    ch.addFilter(_NoResults())
    log.addHandler(fh)
    log.addHandler(ch)
    try:
        os.chmod(LOG_FILE, 0o600)
    except OSError:
        pass


def one_line(s):
    return str(s).replace("\r", "").replace("\n", " ⏎ ")


_SECRET_Q = re.compile(r"([?&#][^=&#\s]*(?:token|key|secret|pass|auth|code|session|sig|jwt)[^=&#\s]*=)[^&#\s\x1d-\x1f\"'<>]*", re.I)
_USERINFO = re.compile(r"//[^/@\s]+:[^/@\s]+@")


def redact(url):
    """Hide secrets in URLs for LOG output only (the workspace file keeps the real URL)."""
    return _USERINFO.sub("//***:***@", _SECRET_Q.sub(r"\1***", url))


class Report:
    """Live per-component results: what worked, what didn't."""
    ICON = {"ok": ("✔", GREEN), "warn": ("⚠", YELLOW), "fail": ("✖", RED), "skip": ("–", DIM)}
    LVL = {"ok": logging.INFO, "warn": logging.WARNING, "fail": logging.ERROR, "skip": logging.INFO}

    def __init__(self):
        self.rows = []

    def add(self, status, comp, detail="", hint=None):
        self.rows.append((status, comp, detail))
        icon, col = self.ICON[status]
        print(f"  {c(col, icon)}  {comp:<16} {detail}")
        if hint:
            print(c(DIM, f"     ↳ {hint}"))
        log.log(self.LVL[status], "RESULT %-4s %s: %s%s", status.upper(), comp, one_line(detail),
                f" | hint: {hint}" if hint else "")

    def count(self, status):
        return sum(1 for r in self.rows if r[0] == status)

    def summary(self):
        ok, warn, fail = self.count("ok"), self.count("warn"), self.count("fail")
        line = f"{ok} ok · {warn} warnings · {fail} failed"
        print("\n  " + c(RED if fail else YELLOW if warn else GREEN, line))
        if warn or fail:
            print(c(DIM, "  details: ws logs --last      (re-run with -vv to see everything live)"))
        return fail


# ================================================================= AppleScript runner
HINTS = {
    "-1743": "macOS blocked automation. System Settings > Privacy & Security > Automation: "
             "allow your terminal app to control this app (or run: tccutil reset AppleEvents).",
    "-1712": "The app didn't answer in time (busy, hung, or a permission dialog is waiting).",
    "-600": "The app isn't running.",
    "-1728": "The app doesn't expose that property to AppleScript.",
    "-25211": "Accessibility permission needed: System Settings > Privacy & Security > Accessibility.",
    "-1719": "Accessibility permission needed: System Settings > Privacy & Security > Accessibility.",
}


def hint_for(err):
    for code, h in HINTS.items():
        if code in err:
            return h
    if "assistive access" in err.lower():
        return HINTS["-25211"]
    return None


class Osa:
    def __init__(self, ok, out, err, rc, secs):
        self.ok, self.out, self.err, self.rc, self.secs = ok, out, err, rc, secs
        self.hint = hint_for(err)


def osa(label, script, timeout=60):
    log.debug("osascript[%s] script: %s", label, one_line(script))
    t0 = time.time()
    try:
        r = subprocess.run(["osascript", "-"], input=script, capture_output=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
    except FileNotFoundError:
        log.error("osascript[%s] osascript not found (not macOS?)", label)
        return Osa(False, "", "osascript not found", 127, 0)
    except subprocess.TimeoutExpired:
        log.error("osascript[%s] TIMEOUT after %ss (a permission dialog may be waiting)", label, timeout)
        return Osa(False, "", "timed out - is a macOS permission dialog waiting?", -1, timeout)
    secs = time.time() - t0
    if r.returncode == 0:
        log.debug("osascript[%s] ok in %.2fs, %d chars: %s", label, secs, len(r.stdout),
                  one_line(redact(r.stdout[:1500])))
    else:
        log.error("osascript[%s] FAILED rc=%s in %.2fs: %s", label, r.returncode, secs, one_line(r.stderr.strip()))
    return Osa(r.returncode == 0, r.stdout, r.stderr.strip(), r.returncode, secs)


def short(err, n=140):
    s = one_line(err.strip().splitlines()[0] if err.strip() else "unknown error")
    return s if len(s) <= n else s[:n] + "…"


def esc(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


def sh(label, cmd, timeout=15):
    """Run an external command; never raise. Returns stdout ('' on any failure) and logs why."""
    try:
        r = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
    except FileNotFoundError:
        log.warning("%s: command not found: %s", label, cmd[0])
        return ""
    except subprocess.TimeoutExpired:
        log.warning("%s: timed out: %s", label, " ".join(cmd))
        return ""
    if r.returncode != 0:
        log.debug("%s: rc=%s stderr=%s", label, r.returncode, one_line(r.stderr.strip()))
    return r.stdout


PRELUDE = 'set recSep to character id 30\nset fldSep to character id 31\nset titleSep to character id 29\n'


def records(out):
    for rec in out.split(RS):
        rec = rec.strip("\r\n")
        if rec:
            yield rec.split(FS)


def running_names():
    r = osa("running apps", 'tell application "System Events" to get name of every application '
                            'process whose background only is false')
    names = {n.strip() for n in r.out.strip().split(", ") if n.strip()}
    log.debug("running apps (%d): %s", len(names), sorted(names))
    return names


# ================================================================= capture: browsers
def browser_capture_script(app):
    # NOTE: bulk property reads + explicit separators. We deliberately avoid the AppleScript
    # constant `tab` inside `tell application "Google Chrome"` because Chrome defines its own `tab` class.
    title_prop = "name" if app == "Safari" else "title"
    return f'''{PRELUDE}
set out to ""
tell application "{app}"
  set winCount to count of windows
  repeat with i from 1 to winCount
    set out to out & "WIN" & recSep
    try
      set urlList to URL of tabs of window i
      set titleList to {title_prop} of tabs of window i
      repeat with j from 1 to count of urlList
        set u to item j of urlList
        set t to ""
        try
          set t to item j of titleList
        end try
        if u is missing value then set u to ""
        if t is missing value then set t to ""
        set out to out & "TAB" & fldSep & u & fldSep & t & recSep
      end repeat
    on error errMsg number errNum
      set out to out & "ERR" & fldSep & ("window " & i & ": " & errMsg & " (" & errNum & ")") & recSep
    end try
  end repeat
end tell
return out'''


def skip_reason(url):
    if not url:
        return "empty URL (missing value)"
    if url in ("about:blank", "chrome://newtab/", "favorites://", "topsites://", "chrome://new-tab-page/"):
        return "blank / new-tab page"
    if not re.match(r"^[a-zA-Z][\w+.-]*:", url):
        return "no URL scheme"
    return None


def parse_browser(out):
    windows, skipped, errors = [], [], []
    for f in records(out):
        kind = f[0]
        if kind == "WIN":
            windows.append([])
        elif kind == "TAB" and windows:
            url = f[1].strip() if len(f) > 1 else ""
            title = f[2] if len(f) > 2 else ""
            why = skip_reason(url)
            if why:
                skipped.append((url, why))
            else:
                windows[-1].append({"url": url, "title": title})
        elif kind == "ERR":
            errors.append(f[1] if len(f) > 1 else "unknown")
        else:
            log.warning("unparseable record: %r", f[:3])
    return [w for w in windows if w], skipped, errors


def snapshot_browser(app, report):
    r = osa(f"capture {app}", browser_capture_script(app))
    if not r.ok:
        report.add("fail", app, f"could not read tabs: {short(r.err)}", r.hint)
        return []
    log.debug("%s raw output (%d chars): %r", app, len(r.out), redact(r.out[:3000]))
    windows, skipped, errors = parse_browser(r.out)
    n = sum(len(w) for w in windows)
    for wi, w in enumerate(windows, 1):
        for t in w:
            log.debug("  %s win%d tab: %s | %s", app, wi, redact(t["url"]), t["title"][:60])
    for url, why in skipped:
        log.debug("  %s skipped %r: %s", app, redact(url), why)
    for e in errors:
        log.warning("%s: %s", app, e)
    if errors:
        report.add("warn", app, f"{n} tabs captured, {len(errors)} window(s) failed: {short(errors[0])}",
                   hint_for(errors[0]))
    elif n == 0:
        report.add("warn", app, f"running but 0 tabs captured ({len(skipped)} skipped - see log)",
                   "run: ws diagnose")
    else:
        extra = f", {len(skipped)} blank skipped" if skipped else ""
        report.add("ok", app, f"{n} tabs in {len(windows)} windows{extra}")
    return windows


# ================================================================= capture: terminals / finder / apps
def tty_info(tty):
    name = tty.replace("/dev/", "")
    ps = sh("ps tty", ["ps", "-t", name, "-o", "pid=,stat=,command="])
    procs = []
    for l in ps.splitlines():
        m = re.match(r"\s*(\d+)\s+(\S+)\s+(.*)", l)
        if m:
            procs.append({"pid": int(m[1]), "stat": m[2], "cmd": m[3]})
    shell = next((p for p in procs if os.path.basename(p["cmd"].split()[0]).lstrip("-") in SHELLS), None)
    cwd = None
    if shell:
        out = sh("lsof cwd", ["lsof", "-a", "-p", str(shell["pid"]), "-d", "cwd", "-Fn"])
        for l in out.splitlines():
            if l.startswith("n"):
                cwd = l[1:]
    else:
        log.warning("tty %s: no shell process found among %s", tty, [p["cmd"][:40] for p in procs])
    fg = [p for p in procs if "+" in p["stat"] and (not shell or p["pid"] != shell["pid"])]
    info = {"cwd": cwd or str(Path.home()), "command": fg[0]["cmd"] if fg else None}
    log.debug("tty %s -> %s", tty, info)
    return info


def terminal_capture_script(app):
    if app == "Terminal":
        body = '''
  repeat with i from 1 to count of windows
    set out to out & "WIN" & recSep
    try
      set ttys to tty of tabs of window i
      repeat with tt in ttys
        set out to out & "TTY" & fldSep & (tt as text) & recSep
      end repeat
    on error errMsg number errNum
      set out to out & "ERR" & fldSep & errMsg & recSep
    end try
  end repeat'''
    else:
        body = '''
  repeat with i from 1 to count of windows
    set out to out & "WIN" & recSep
    try
      repeat with tb in tabs of window i
        repeat with se in sessions of tb
          set out to out & "TTY" & fldSep & (tty of se) & recSep
        end repeat
      end repeat
    on error errMsg number errNum
      set out to out & "ERR" & fldSep & errMsg & recSep
    end try
  end repeat'''
    return f'{PRELUDE}\nset out to ""\ntell application "{app}"{body}\nend tell\nreturn out'


def snapshot_terminal(app, report):
    r = osa(f"capture {app}", terminal_capture_script(app))
    if not r.ok:
        report.add("fail", app, f"could not read tabs: {short(r.err)}", r.hint)
        return []
    groups = []
    for f in records(r.out):
        if f[0] == "WIN":
            groups.append([])
        elif f[0] == "TTY" and groups and len(f) > 1:
            groups[-1].append(tty_info(f[1].strip()))
        elif f[0] == "ERR":
            log.warning("%s: %s", app, f[1:] )
    groups = [g for g in groups if g]
    n = sum(len(g) for g in groups)
    report.add("ok" if n else "warn", app, f"{n} tabs in {len(groups)} windows")
    return groups


def snapshot_finder(report):
    script = f'''{PRELUDE}
set out to ""
tell application "Finder"
  repeat with i from 1 to count of Finder windows
    try
      set out to out & "PATH" & fldSep & (POSIX path of ((target of Finder window i) as alias)) & recSep
    end try
  end repeat
end tell
return out'''
    r = osa("capture Finder", script)
    if not r.ok:
        report.add("fail", "Finder", f"could not read windows: {short(r.err)}", r.hint)
        return []
    paths = [f[1] for f in records(r.out) if f[0] == "PATH" and len(f) > 1]
    for p in paths:
        log.debug("  Finder window: %s", p)
    report.add("ok", "Finder", f"{len(paths)} windows")
    return paths


def snapshot_apps(report):
    script = f'''{PRELUDE}
set out to ""
tell application "System Events"
  repeat with p in (application processes whose background only is false)
    set titles to ""
    try
      repeat with w in windows of p
        try
          set titles to titles & (name of w) & titleSep
        end try
      end repeat
    end try
    set pth to ""
    try
      set pth to POSIX path of ((application file of p) as alias)
    end try
    set out to out & "APP" & fldSep & (name of p) & fldSep & pth & fldSep & titles & recSep
  end repeat
end tell
return out'''
    r = osa("capture apps", script)
    if not r.ok:
        report.add("fail", "Apps", f"could not list apps: {short(r.err)}", r.hint)
        return []
    apps = []
    for f in records(r.out):
        if f[0] == "APP" and len(f) > 1 and f[1]:
            titles = [t for t in (f[3].split(TS) if len(f) > 3 else []) if t]
            apps.append({"name": f[1], "path": f[2] if len(f) > 2 else "", "window_titles": titles})
            log.debug("  app: %s | %s | %d windows", f[1], f[2] if len(f) > 2 else "", len(titles))
    report.add("ok" if apps else "fail", "Apps", f"{len(apps)} running")
    if apps and not any(a["window_titles"] for a in apps):
        report.add("warn", "Window titles", "none readable", HINTS["-25211"])
    return apps


def snapshot_processes():
    skip = ("/System/", "/usr/libexec", "/usr/sbin", "/usr/bin/", "/sbin/", "/Library/Apple")
    out = []
    ps = sh("ps user", ["ps", "-U", os.environ.get("USER", ""), "-o", "pid=,etime=,command="])
    for l in ps.splitlines():
        m = re.match(r"\s*(\d+)\s+(\S+)\s+(.*)", l)
        if not m:
            continue
        cmd = m[3]
        if cmd.startswith(skip) or "Helper" in cmd or ".app/Contents/Frameworks/" in cmd:
            continue
        if cmd.startswith(("ps ", "lsof ", "osascript")) or "ws save" in cmd:
            continue
        out.append({"pid": int(m[1]), "uptime": m[2], "command": cmd[:400]})
    return out


def snapshot_ports():
    ports, cur = [], {}
    o = sh("lsof ports", ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpcn"])
    for l in o.splitlines():
        if l.startswith("p"):
            cur = {"pid": int(l[1:])}
        elif l.startswith("c"):
            cur["process"] = l[1:]
        elif l.startswith("n"):
            ports.append({**cur, "address": l[1:]})
    return ports


# ================================================================= commands: save
def ws_path(name):
    return DIR / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', name)}.json"


def cmd_save(args):
    print(c(BOLD, f"\n  Saving workspace '{args.name}'") + c(DIM, f"   (run {RUN_ID})"))
    rep = Report()
    apps = snapshot_apps(rep)
    if not apps:
        rep.add("fail", "Abort", "no apps listed - nothing meaningful to save",
                "Allow your terminal to control System Events (Automation permission)")
        rep.summary()
        return 1
    names = {a["name"] for a in apps}
    low = {n.lower() for n in names}

    browsers = {}
    for b in BROWSERS:
        if b in names:
            browsers[b] = snapshot_browser(b, rep)
    for u in UNSUPPORTED_BROWSERS:
        hit = next((n for n in names if n.lower().startswith(u)), None)
        if hit:
            rep.add("skip", hit, "running, but this browser has no tab API - tabs NOT saved")

    terminals = {t: snapshot_terminal(t, rep) for t in TERMINALS if t in names}
    finder = snapshot_finder(rep) if "Finder" in names else []

    data = {
        "version": VERSION, "name": args.name,
        "saved_at": datetime.now().isoformat(timespec="seconds"),
        "apps": apps, "browsers": browsers, "terminals": terminals, "finder": finder,
        "processes": snapshot_processes(), "listening_ports": snapshot_ports(),
    }
    DIR.mkdir(parents=True, exist_ok=True)
    p = ws_path(args.name)
    p.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.chmod(p, 0o600)
    log.info("saved %s (%d bytes)", p, p.stat().st_size)
    print(c(DIM, f"\n  → {p}"))
    return 1 if rep.summary() else 0


# ================================================================= commands: start
def norm_url(u):
    return re.sub(r"^https?://", "", u.strip()).rstrip("/").lower()


def restore_chromium(app, windows, reuse, rep):
    ok = bad = 0
    for i, w in enumerate(windows):
        L = [f'tell application "{app}"', "activate"]
        if i == 0 and reuse:
            L += ["repeat 40 times", "if (count of windows) > 0 then exit repeat", "delay 0.5",
                  "end repeat", "set w to front window"]
        else:
            L.append("set w to make new window")
        L.append(f'set URL of active tab of w to "{esc(w[0]["url"])}"')
        for t in w[1:]:
            L.append(f'tell w to make new tab with properties {{URL:"{esc(t["url"])}"}}')
        L.append("end tell")
        r = osa(f"restore {app} window {i + 1}", "\n".join(L))
        if r.ok:
            ok += len(w)
        else:
            bad += len(w)
            rep.add("fail", app, f"window {i + 1} ({len(w)} tabs) failed: {short(r.err)}", r.hint)
    return ok, bad


def restore_safari(windows, rep):
    ok = bad = 0
    for i, w in enumerate(windows):
        L = ['tell application "Safari"', "activate",
             f'make new document with properties {{URL:"{esc(w[0]["url"])}"}}']
        for t in w[1:]:
            L.append(f'tell front window to make new tab with properties {{URL:"{esc(t["url"])}"}}')
        L.append("end tell")
        r = osa(f"restore Safari window {i + 1}", "\n".join(L))
        if r.ok:
            ok += len(w)
        else:
            bad += len(w)
            rep.add("fail", "Safari", f"window {i + 1} failed: {short(r.err)}", r.hint)
    return ok, bad


def verify_browser(app, expected, rep, opened):
    time.sleep(3)
    r = osa(f"verify {app}", browser_capture_script(app))
    if not r.ok:
        rep.add("warn", app, f"{opened} tabs sent, but couldn't verify: {short(r.err)}", r.hint)
        return
    current = {norm_url(t["url"]) for w in parse_browser(r.out)[0] for t in w}
    want = [t["url"] for w in expected for t in w]
    missing = [u for u in want if norm_url(u) not in current]
    for u in missing:
        log.warning("%s: not found after restore: %s", app, redact(u))
    if missing:
        rep.add("warn", app, f"opened {opened}, verified {len(want) - len(missing)}/{len(want)} "
                             f"({len(missing)} not found - redirect or still loading?)")
    else:
        rep.add("ok", app, f"{len(want)} tabs restored, verified {len(want)}/{len(want)}")


def tab_command(tab, rerun):
    cmd = f"cd {shlex.quote(tab['cwd'])}"
    if rerun and tab.get("command"):
        cmd += f" && {tab['command']}"
    return esc(cmd)


def restore_terminal_app(windows, rerun, rep):
    bad = 0
    for wi, w in enumerate(windows, 1):
        L = ['tell application "Terminal"', "activate"]
        for i, tab in enumerate(w):
            cm = tab_command(tab, rerun)
            if i == 0:
                L.append(f'do script "{cm}"')
            else:
                L += ["try", 'tell application "System Events" to keystroke "t" using command down',
                      "delay 0.5", f'do script "{cm}" in front window', "on error",
                      f'do script "{cm}"', "end try"]
        L.append("end tell")
        r = osa(f"restore Terminal window {wi}", "\n".join(L))
        if not r.ok:
            bad += 1
            rep.add("fail", "Terminal", f"window {wi} failed: {short(r.err)}", r.hint)
    return bad


def restore_iterm(windows, rerun, rep):
    bad = 0
    for wi, w in enumerate(windows, 1):
        L = ['tell application "iTerm2"', "activate"]
        for i, tab in enumerate(w):
            cm = tab_command(tab, rerun)
            L.append("set w to (create window with default profile)" if i == 0
                     else "tell w to create tab with default profile")
            L.append(f'tell current session of w to write text "{cm}"')
        L.append("end tell")
        r = osa(f"restore iTerm2 window {wi}", "\n".join(L))
        if not r.ok:
            bad += 1
            rep.add("fail", "iTerm2", f"window {wi} failed: {short(r.err)}", r.hint)
    return bad


def wait_running(app, timeout=25):
    end = time.time() + timeout
    while time.time() < end:
        if app in running_names():
            return True
        time.sleep(1)
    return False


def cmd_start(args):
    p = ws_path(args.name)
    if not p.exists():
        print(f"No workspace named '{args.name}'. Try: ws list")
        return 1
    data = json.loads(p.read_text(encoding="utf-8"))
    print(c(BOLD, f"\n  Starting workspace '{args.name}'") +
          c(DIM, f"   (saved {data['saved_at']}, run {RUN_ID})"))
    rep = Report()

    before = running_names()
    if not before:
        log.warning("could not read running apps; will try to launch everything")

    # 1. apps
    launched, already, failed = [], 0, []
    for a in data["apps"]:
        if a["name"] in before or a["name"] == "Finder":
            already += 1
            continue
        target = a["path"] if a["path"] and os.path.exists(a["path"]) else None
        cmd = ["open", target] if target else ["open", "-a", a["name"]]
        try:
            r = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace")
        except FileNotFoundError:
            r = subprocess.CompletedProcess(cmd, 127, "", "'open' command not found")
        if r.returncode == 0:
            launched.append(a["name"])
            log.info("launched %s via %s", a["name"], cmd)
        else:
            failed.append(a["name"])
            log.error("launch FAILED %s: %s", a["name"], one_line(r.stderr))
    if failed:
        rep.add("warn", "Apps", f"launched {len(launched)}, already open {already}, "
                                f"FAILED: {', '.join(failed)}")
    else:
        rep.add("ok", "Apps", f"launched {len(launched)}, already open {already}")

    # 2. browsers
    for app, windows in data["browsers"].items():
        if not windows:
            continue
        total = sum(len(w) for w in windows)
        if not wait_running(app):
            rep.add("fail", app, "app did not start in time")
            continue
        if app == "Safari":
            ok, bad = restore_safari(windows, rep)
        else:
            ok, bad = restore_chromium(app, windows, reuse=(app not in before), rep=rep)
        if ok:
            verify_browser(app, windows, rep, ok)
        elif not bad:
            rep.add("warn", app, f"nothing restored (0 of {total})")

    # 3. terminals
    for app, windows in data["terminals"].items():
        if not windows:
            continue
        n = sum(len(w) for w in windows)
        wait_running(app, 10)
        bad = (restore_iterm if app == "iTerm2" else restore_terminal_app)(windows, args.run, rep)
        if not bad:
            rep.add("ok", app, f"{n} tabs restored{' (commands re-run)' if args.run else ''}")

    # 4. Finder
    paths = list(dict.fromkeys(data["finder"]))
    gone = [x for x in paths if not os.path.exists(x)]
    for x in paths:
        if x not in gone:
            sh("open finder", ["open", x])
    for x in gone:
        log.warning("Finder path no longer exists: %s", x)
    if paths:
        rep.add("warn" if gone else "ok", "Finder", f"{len(paths) - len(gone)} opened"
                + (f", {len(gone)} missing folders" if gone else ""))

    return 1 if rep.summary() else 0


# ================================================================= list / show / delete
def summarize(d):
    print(f"Apps ({len(d['apps'])}): " + ", ".join(a["name"] for a in d["apps"]))
    for b, wins in d["browsers"].items():
        print(f"{b}: {len(wins)} windows, {sum(len(w) for w in wins)} tabs")
    for t, wins in d["terminals"].items():
        tabs = [tab for w in wins for tab in w]
        print(f"{t}: {len(tabs)} tabs")
        for tab in tabs:
            print(f"    {tab['cwd']}" + (f"   $ {tab['command']}" if tab["command"] else ""))
    if d["finder"]:
        print(f"Finder windows: {len(d['finder'])}")


def cmd_list(_):
    files = sorted(DIR.glob("*.json")) if DIR.exists() else []
    if not files:
        print("No workspaces yet. Create one with: ws save <name>")
    for f in files:
        d = json.loads(f.read_text(encoding="utf-8"))
        tabs = sum(len(w) for ws_ in d["browsers"].values() for w in ws_)
        print(f"{d['name']:<24} saved {d['saved_at']}   {len(d['apps'])} apps, {tabs} tabs")
    return 0


def cmd_show(args):
    p = ws_path(args.name)
    if not p.exists():
        print(f"No workspace named '{args.name}'.")
        return 1
    d = json.loads(p.read_text(encoding="utf-8"))
    summarize(d)
    for b, wins in d["browsers"].items():
        for i, w in enumerate(wins, 1):
            print(f"\n{b} - window {i}")
            for t in w:
                print(f"  {t['title'][:50]:<50}  {t['url']}")
    return 0


def cmd_delete(args):
    p = ws_path(args.name)
    if p.exists():
        p.unlink()
        print(f"Deleted '{args.name}'.")
    else:
        print(f"No workspace named '{args.name}'.")
    return 0


# ================================================================= diagnose
def cmd_diagnose(args):
    print(c(BOLD, "\n  ws diagnose") + c(DIM, f"   (run {RUN_ID})"))
    mac = sh("sw_vers", ["sw_vers", "-productVersion"]).strip()
    print(f"  macOS {mac or '?'} · python {platform.python_version()} · "
          f"terminal {os.environ.get('TERM_PROGRAM', '?')} · ws {VERSION}")
    log.info("diagnose: macOS=%s python=%s term=%s", mac, platform.python_version(), os.environ.get("TERM_PROGRAM"))

    rep = Report()
    names = running_names()
    probe = osa("probe System Events", 'tell application "System Events" to get name of first application process')
    if probe.ok:
        rep.add("ok", "System Events", f"automation works ({len(names)} apps visible)")
    else:
        rep.add("fail", "System Events", short(probe.err), probe.hint)

    for app in BROWSERS:
        if app not in names:
            rep.add("skip", app, "not running")
            continue
        r = osa(f"diagnose {app}", browser_capture_script(app))
        if not r.ok:
            rep.add("fail", app, short(r.err), r.hint)
            continue
        windows, skipped, errors = parse_browser(r.out)
        n = sum(len(w) for w in windows)
        rep.add("ok" if n and not errors else "warn", app,
                f"{n} tabs / {len(windows)} windows / {len(skipped)} skipped / {len(errors)} errors "
                f"({r.secs:.1f}s)")
        print(c(DIM, f"     raw output (first 400 chars): {redact(r.out)[:400]!r}"))
        for url, why in skipped[:5]:
            print(c(DIM, f"     skipped: {redact(url)[:70]!r} → {why}"))
        for e in errors[:3]:
            print(c(YELLOW, f"     error: {e}"))
            if hint_for(e):
                print(c(DIM, f"     ↳ {hint_for(e)}"))

    for u in UNSUPPORTED_BROWSERS:
        hit = next((n for n in names if n.lower().startswith(u)), None)
        if hit:
            rep.add("skip", hit, "running but unsupported (no AppleScript tab API)")

    for t in TERMINALS:
        if t in names:
            groups = snapshot_terminal(t, rep)
            for g in groups[:3]:
                for tab in g[:3]:
                    print(c(DIM, f"     {tab['cwd']}  {tab['command'] or ''}"))
    rep.summary()
    print(c(DIM, f"\n  full log: {LOG_FILE}"))
    return 0


# ================================================================= logs
def cmd_logs(args):
    if args.path:
        print(LOG_FILE)
        return 0
    if not LOG_FILE.exists():
        print("No log yet. Run any ws command first.")
        return 0
    if args.follow:
        os.execvp("tail", ["tail", "-n", str(args.n), "-f", str(LOG_FILE)])
    lines = LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
    if args.last and lines:
        m = re.search(r"\[([0-9a-f]{6})\]", lines[-1])
        if m:
            lines = [l for l in lines if f"[{m.group(1)}]" in l]
    if args.errors:
        lines = [l for l in lines if " WARNING " in l or " ERROR " in l]
    for l in lines[-args.n:]:
        col = RED if " ERROR " in l else YELLOW if " WARNING " in l else DIM if " DEBUG " in l else None
        print(c(col, l) if col else l)
    return 0


# ================================================================= main
def main():
    if sys.platform != "darwin" and not os.environ.get("WS_ALLOW_NON_MAC"):
        sys.exit("ws only works on macOS.")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-v", "--verbose", action="count", default=0, help="-v info, -vv debug on the console")

    ap = argparse.ArgumentParser(prog="ws", description="Save and restore your Mac workspace.")
    ap.add_argument("--version", action="version", version=f"ws {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("save", parents=[common], help="snapshot the current workspace")
    s.add_argument("name")
    s.set_defaults(fn=cmd_save)
    s = sub.add_parser("start", parents=[common], help="restore a workspace")
    s.add_argument("name")
    s.add_argument("--run", action="store_true", help="re-run the command in each terminal tab")
    s.set_defaults(fn=cmd_start)
    s = sub.add_parser("list", parents=[common], help="list workspaces")
    s.set_defaults(fn=cmd_list)
    s = sub.add_parser("show", parents=[common], help="show workspace contents")
    s.add_argument("name")
    s.set_defaults(fn=cmd_show)
    s = sub.add_parser("delete", parents=[common], help="delete a workspace")
    s.add_argument("name")
    s.set_defaults(fn=cmd_delete)
    s = sub.add_parser("diagnose", parents=[common], help="test every capture path, show raw output")
    s.set_defaults(fn=cmd_diagnose)
    s = sub.add_parser("logs", help="read the log")
    s.add_argument("-n", type=int, default=80, help="lines to show (default 80)")
    s.add_argument("--last", action="store_true", help="only the most recent run")
    s.add_argument("--errors", action="store_true", help="only warnings and errors")
    s.add_argument("-f", "--follow", action="store_true", help="follow the log live")
    s.add_argument("--path", action="store_true", help="print log file path")
    s.set_defaults(fn=cmd_logs, verbose=0)

    args = ap.parse_args()
    if args.cmd == "logs":
        log.addHandler(logging.NullHandler())
    else:
        setup_logging(args.verbose)
        log.info("ws %s | cmd=%s | argv=%s", VERSION, args.cmd, sys.argv[1:])
    try:
        code = args.fn(args)
    except KeyboardInterrupt:
        log.warning("interrupted by user")
        code = 130
    except Exception:
        log.error("CRASH: %s", one_line(traceback.format_exc()))
        print(c(RED, "\n  ws crashed. Details: ws logs --last"))
        code = 2
    log.info("exit code %s", code)
    sys.exit(code)


if __name__ == "__main__":
    main()
