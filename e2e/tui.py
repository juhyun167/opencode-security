"""Drive the opencode terminal UI in a pseudo-terminal and read its screen (needs the pyte package).

  steps = [("wait", "text on screen", seconds), ("type", "text"), ("key", "enter"), ("sleep", seconds), ("dump",)]
  python3 e2e/tui.py <dir> <steps.json> [opencode args...]
"""
import fcntl, json, os, pty, select, struct, sys, termios, time
import pyte

KEYS = {"enter": "\r", "esc": "\x1b", "tab": "\t", "up": "\x1b[A", "down": "\x1b[B", "ctrl-c": "\x03", "space": " ", "backspace": "\x7f"}
COLS, ROWS = 140, 45

def main():
    cwd, steps_file, *args = sys.argv[1:]
    steps = json.load(open(steps_file))
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(cwd)
        os.environ["TERM"] = "xterm-256color"
        os.execvp("opencode", ["opencode", *args])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    screen = pyte.Screen(COLS, ROWS)
    stream = pyte.ByteStream(screen)

    def pump(seconds):
        end = time.time() + seconds
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.1)
            if fd in r:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    return False
                if not data:
                    return False
                stream.feed(data)
                # answer the terminal queries a TUI waits for (cursor position, device attributes)
                if b"\x1b[6n" in data:
                    os.write(fd, b"\x1b[1;1R")
                if b"\x1b[c" in data:
                    os.write(fd, b"\x1b[?62;c")
        return True

    def text():
        return "\n".join(line.rstrip() for line in screen.display)

    ok = True
    for step in steps:
        kind = step[0]
        if kind == "sleep":
            pump(step[1])
        elif kind == "wait":
            end = time.time() + step[2]
            while step[1] not in text() and time.time() < end:
                pump(0.3)
            found = step[1] in text()
            print(f"{'ok' if found else 'FAILED'}: wait {step[1]!r}")
            if not found:
                ok = False
                print(text())
                break
        elif kind == "type":
            for ch in step[1]:
                os.write(fd, ch.encode())
                pump(0.02)
        elif kind == "key":
            os.write(fd, KEYS.get(step[1], step[1]).encode())
            pump(0.3)
        elif kind == "dump":
            print("-" * COLS)
            print("\n".join(l for l in text().split("\n") if l.strip()))
            print("-" * COLS)
    try:
        os.write(fd, b"\x03")
        pump(0.5)
        os.write(fd, b"\x03")
        pump(1.5)
        os.kill(pid, 15)
    except OSError:
        pass
    sys.exit(0 if ok else 1)

main()
