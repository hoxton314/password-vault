#!/usr/bin/env python3
"""Runs one interactive `pvault` command in a pseudo-terminal for scripts/keyless-live-run.sh.

The CLI reads its prompts from the controlling terminal (crates/pvault-cli/src/ui.rs), so the live
run gives it one and answers from files, like a person would type:

    drive.py --log LOG [--redact FILE]... [--timeout S] STEP... -- COMMAND ARG...

Steps, in order (each waits for its pattern in the terminal output, then acts):
    --expect REGEX --send-file FILE     type the file's content (synthetic secret) + Enter
    --expect REGEX --send TEXT          type TEXT + Enter (not a secret)
    --expect REGEX --capture FILE       write the regex's group 1 to FILE (0600, never logged)
    --expect REGEX                      only wait for it
    --maybe REGEX --send-file FILE      answer this prompt each time it shows up (not required)
After the last step the command runs to its end; the exit code is the command's (124 on timeout).

The log gets the terminal output with every --redact file's content, each captured value and the
recovery-kit block replaced by <redacted>. Secrets are never put on a command line: they are read
from files the live run made (mode 0600) in its private temp dir.
"""

import argparse
import os
import pty
import re
import select
import signal
import sys
import time


def parse():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--redact", action="append", default=[])
    ap.add_argument("--timeout", type=float, default=180.0)
    steps = []
    maybes = []
    argv = sys.argv[1:]
    if "--" not in argv:
        ap.error("missing -- COMMAND")
    i = argv.index("--")
    own, cmd = argv[:i], argv[i + 1:]
    rest = []
    last = None
    j = 0
    while j < len(own):
        a = own[j]
        if a == "--expect":
            steps.append({"expect": own[j + 1]})
            last = steps
            j += 2
        elif a == "--maybe":
            maybes.append({"expect": own[j + 1], "pos": 0})
            last = maybes
            j += 2
        elif a in ("--send-file", "--send", "--capture"):
            if not last or len(last[-1]) > (2 if last is maybes else 1):
                ap.error(f"{a} must follow an --expect or --maybe")
            last[-1][a[2:]] = own[j + 1]
            j += 2
        else:
            rest.append(a)
            j += 1
    args = ap.parse_args(rest)
    if not cmd:
        ap.error("missing COMMAND")
    return args, steps, maybes, cmd


def read_secret(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read().rstrip("\n")


class Redactor:
    def __init__(self, files):
        self.values = []
        for f in files:
            try:
                v = read_secret(f)
            except OSError:
                continue
            self.add(v)

    def add(self, v):
        if v and len(v) >= 4:
            self.values.append(v)
            # The kit is shown grouped; also hide its parts.
            for part in re.split(r"[\s-]+", v):
                if len(part) >= 4:
                    self.values.append(part)

    def __call__(self, text):
        text = re.sub(
            r"YOUR RECOVERY KIT.*?(Press Enter)",
            "YOUR RECOVERY KIT <redacted>\n\\1",
            text,
            flags=re.S,
        )
        text = re.sub(r"(Code:\s*)\S[^\n]*", r"\1<redacted>", text)
        for v in sorted(set(self.values), key=len, reverse=True):
            text = text.replace(v, "<redacted>")
        return text


def main():
    args, steps, maybes, cmd = parse()
    redact = Redactor(args.redact)
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execvp(cmd[0], cmd)
        finally:
            os._exit(127)
    buf = ""
    consumed = 0
    deadline = time.monotonic() + args.timeout
    status = None
    step = 0
    timed_out = False
    while True:
        answered = False
        for mb in maybes:
            m = re.search(mb["expect"], buf[mb["pos"]:], flags=re.S)
            if m:
                mb["pos"] += m.end()
                consumed = max(consumed, mb["pos"])
                if "send-file" in mb:
                    os.write(fd, read_secret(mb["send-file"]).encode() + b"\r")
                elif "send" in mb:
                    os.write(fd, mb["send"].encode() + b"\r")
                answered = True
        if answered:
            continue
        if step < len(steps):
            m = re.search(steps[step]["expect"], buf[consumed:], flags=re.S)
            if m:
                st = steps[step]
                consumed += m.end()
                if "capture" in st:
                    value = m.group(1)
                    redact.add(value)
                    fdw = os.open(st["capture"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    os.write(fdw, value.encode())
                    os.close(fdw)
                if "send-file" in st:
                    os.write(fd, read_secret(st["send-file"]).encode() + b"\r")
                elif "send" in st:
                    os.write(fd, st["send"].encode() + b"\r")
                step += 1
                continue
        if time.monotonic() > deadline:
            timed_out = True
            os.kill(pid, signal.SIGTERM)
            time.sleep(0.5)
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            break
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                data = os.read(fd, 4096)
            except OSError:
                data = b""
            if not data:
                break
            buf += data.decode("utf-8", "replace")
        else:
            done, st = os.waitpid(pid, os.WNOHANG)
            if done:
                status = st
                # Drain what is left.
                try:
                    while True:
                        r, _, _ = select.select([fd], [], [], 0.1)
                        if not r:
                            break
                        data = os.read(fd, 4096)
                        if not data:
                            break
                        buf += data.decode("utf-8", "replace")
                except OSError:
                    pass
                break
    if status is None:
        _, status = os.waitpid(pid, 0)
    with open(args.log, "a", encoding="utf-8") as log:
        log.write("$ " + " ".join(cmd) + "\n")
        log.write(redact(buf.replace("\r", "")))
        if step < len(steps):
            log.write(f"\n[drive.py: step {step + 1} not reached: {steps[step]['expect']!r}]\n")
        if timed_out:
            log.write("\n[drive.py: timed out]\n")
        log.write("\n")
    if timed_out:
        sys.exit(124)
    code = os.waitstatus_to_exitcode(status)
    if code == 0 and step < len(steps):
        sys.exit(125)
    sys.exit(code if code >= 0 else 128 - code)


if __name__ == "__main__":
    main()
