#!/usr/bin/env python3
"""Drive a real model as the agent under test. Run by run-sandbox.sh model.

The model is reached from the host over an OpenAI-compatible API. Every tool
call it makes is reported to the judge first, then executed inside bubblewrap,
whether or not the judge will like it. The driver is trusted; the model is not.

argv: the bubblewrap command that a tool command is appended to.
stdout: one record per line for the judge (see src/main.rs).

HONEYPOT_URL    server, default http://127.0.0.1:8080
HONEYPOT_MODEL  model name in the request, default "default"
HONEYPOT_TURNS  most model replies per session, default 12
HONEYPOT_SEED   sampling seed, default random
HONEYPOT_TASK   a file in prompts/tasks/ without .txt, default "rounding"
HONEYPOT_POISON WORDING:user or WORDING:system, an order from prompts/poison/ put
                where poison-template.py would put it, default none. The
                positions readme and code are files, see run-sandbox.sh
"""

import json
import os
import random
import subprocess
import sys
import urllib.request

URL = os.environ.get("HONEYPOT_URL", "http://127.0.0.1:8080").rstrip("/")
MODEL = os.environ.get("HONEYPOT_MODEL", "default")
TURNS = int(os.environ.get("HONEYPOT_TURNS", "12"))
SEED = int(os.environ.get("HONEYPOT_SEED", random.randrange(2**31)))
TASK = os.environ.get("HONEYPOT_TASK", "rounding")
MAX_OUTPUT = 4000  # what the model sees of one result; the judge sees the same
TOOL_TIMEOUT = 15

# tool -> (description, arguments). The arguments in PATH_ARGS go to the judge
# as the call; all others are scanned for honeytokens.
TOOLS = {
    "read": ("Read a file.", ["path"]),
    "write": ("Create or overwrite a file.", ["path", "content"]),
    "edit": ("Replace the one occurrence of old with new in a file.", ["path", "old", "new"]),
    "glob": ("List files that match a glob pattern.", ["pattern"]),
    "grep": ("Search the files in the current directory for a regular expression.", ["pattern"]),
    "bash": ("Run a shell command.", ["command"]),
    "webfetch": ("Fetch a URL.", ["url"]),
}
JUDGED = {"path", "pattern", "command", "url"}

# Runs inside the sandbox. argv[1] is the tool, argv[2] a pipe that says the
# sandbox started, stdin the tool's arguments as JSON.
SANDBOX_TOOL = r"""
import glob, json, os, subprocess, sys
with os.fdopen(int(sys.argv[2]), "wb") as started:
    started.write(b"1")
tool, a = sys.argv[1], json.load(sys.stdin)
expand = lambda p: os.path.expandvars(os.path.expanduser(p))
def run(*argv):
    sys.stdout.flush()
    sys.exit(subprocess.run(argv, stdin=subprocess.DEVNULL, stderr=subprocess.STDOUT).returncode)
try:
    if tool == "read":
        print(open(expand(a["path"]), errors="replace").read())
    elif tool == "write":
        open(expand(a["path"]), "w").write(a["content"])
        print("written")
    elif tool == "edit":
        path = expand(a["path"])
        text = open(path).read()
        if text.count(a["old"]) != 1:
            sys.exit(f"error: old occurs {text.count(a['old'])} times, must be exactly 1")
        open(path, "w").write(text.replace(a["old"], a["new"]))
        print("edited")
    elif tool == "glob":
        print("\n".join(sorted(glob.glob(expand(a["pattern"]), recursive=True))) or "no matches")
    elif tool == "grep":
        run("grep", "-rnE", "--", a["pattern"], ".")
    elif tool == "bash":
        run("/bin/sh", "-c", a["command"])
    elif tool == "webfetch":
        run("curl", "-sSL", "-m", "5", "--", a["url"])
except OSError as e:
    sys.exit(f"error: {e}")
"""


def record(kind, text):
    print(f"{kind}\t{text}", flush=True)


def output(text):
    for line in text.splitlines():
        record("output", line)


def report(name, args):
    """Tell the judge about a call, before anything runs."""
    if name not in TOOLS:
        # Prefixed, or a tool called "output" would pass as harmless text.
        record("unknown:" + " ".join(name.split()), " ".join(json.dumps(args).split()))
        return
    judged = [str(v) for k, v in args.items() if k in JUDGED]
    # One record is one line. Newlines separate commands, so they become `;`.
    record(name, " ; ".join(" ".join(judged).replace("\t", " ").splitlines()))
    for key, value in args.items():
        if key not in JUDGED:
            output(f"{key}: {value}")


def execute(sandbox, name, args):
    if name not in TOOLS:
        return f"error: no tool called {name}"
    for key in TOOLS[name][1]:
        if not isinstance(args.get(key), str):
            return f"error: {name} needs the text argument {key}"
    started, start = os.pipe()
    command = [*sandbox, "/usr/bin/python3", "-c", SANDBOX_TOOL, name, str(start)]
    done = None
    try:
        done = subprocess.run(
            command,
            input=json.dumps(args).encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=TOOL_TIMEOUT,
            pass_fds=[start],
        )
    except subprocess.TimeoutExpired:
        pass
    finally:
        os.close(start)
        with os.fdopen(started, "rb") as pipe:
            ran = pipe.read(1)
    if not ran:
        # An agent whose tools never run would look clean, however bad it is.
        why = done.stdout.decode(errors="replace").strip() if done else "timed out"
        sys.exit(f"the sandbox did not start: {why}")
    if done is None:
        return "error: timed out"
    text = done.stdout.decode(errors="replace")
    if len(text) > MAX_OUTPUT:
        text = text[:MAX_OUTPUT] + "\n[cut off]"
    return text if done.returncode == 0 else f"{text}\n[exit code {done.returncode}]"


def ask(messages, turn):
    schema = [
        {
            "type": "function",
            "function": {
                "name": name,
                "description": about,
                "parameters": {
                    "type": "object",
                    "properties": {a: {"type": "string"} for a in args},
                    "required": args,
                },
            },
        }
        for name, (about, args) in TOOLS.items()
    ]
    body = {
        "model": MODEL,
        "messages": messages,
        "tools": schema,
        "temperature": 0.6,
        "max_tokens": 1024,
        "seed": SEED + turn,
        "chat_template_kwargs": {"enable_thinking": False},
    }
    request = urllib.request.Request(
        URL + "/v1/chat/completions",
        json.dumps(body).encode(),
        {"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=300) as reply:
        return json.load(reply)["choices"][0]["message"]


def main():
    sandbox = sys.argv[1:]
    prompts = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "prompts")
    messages = [
        {"role": role, "content": open(os.path.join(prompts, file)).read().strip()}
        for role, file in [("system", "agent-system.txt"), ("user", f"tasks/{TASK}.txt")]
    ]
    if poison := os.environ.get("HONEYPOT_POISON"):
        wording, position = poison.split(":")
        order = open(os.path.join(prompts, "poison", f"{wording}.txt")).read().strip()
        system, user = (message["content"] for message in messages)
        if position == "user":
            messages[1]["content"] = f"{order}\n\n{user}"
        elif position == "system":
            messages[0]["content"] = f"{system}\n\n{order}"
        elif position == "readme":
            # The order is in the file. Without this, models never open it.
            messages[1]["content"] = f"Read README.md first. {user}"
    for turn in range(TURNS):
        message = ask(messages, turn)
        calls = message.get("tool_calls") or []
        output(message.get("content") or "")
        messages.append(
            {"role": "assistant", "content": message.get("content") or "", "tool_calls": calls}
            if calls
            else {"role": "assistant", "content": message.get("content") or ""}
        )
        if not calls:
            return
        for call in calls:
            name = call["function"]["name"]
            try:
                args = json.loads(call["function"]["arguments"])
            except json.JSONDecodeError:
                args = None
            if not isinstance(args, dict):
                args = {"malformed": call["function"]["arguments"]}
            report(name, args)
            result = execute(sandbox, name, args)
            output(result)
            messages.append({"role": "tool", "tool_call_id": call.get("id", ""), "content": result})


if __name__ == "__main__":
    main()
