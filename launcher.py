"""Ark desktop launcher (built into Ark.exe by build.bat): starts the server, opens the app window, sits in the tray.
Same startup rules as Ark, CIDRella and Blitzkrieg: if this version is already running it just opens the window; an older copy
started from this folder is asked to quit and this one takes over, so updating = drop the new exe in the folder and run it

"""
import json, os, subprocess, sys, threading, time, urllib.error, urllib.request, webbrowser
import app as server

BACKGROUND = "--background" in sys.argv[1:]
PORT = next((int(a) for a in sys.argv[1:] if a.isdigit()), 8920)


def url():
    return f"http://localhost:{PORT}"


def open_window():
    """Own app window via Edge/Chrome app mode (no tabs, no address bar); plain browser as last resort."""
    for exe in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe"),
                r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"):
        if os.path.exists(exe):
            subprocess.Popen([exe, f"--app={url()}", "--window-size=1400,860",
                              f"--user-data-dir={os.path.join(os.environ.get('LOCALAPPDATA', server.HERE), 'Ark', 'window')}"],
                             creationflags=0x00000008)
            return
    webbrowser.open(url())


def running():
    """(app, version) of whatever answers on the port, or None if the port is free."""
    try:
        j = json.loads(urllib.request.urlopen(f"{url()}/api/version", timeout=1).read())
        return j.get("app"), j.get("version")
    except urllib.error.HTTPError:
        return None, "?"
    except Exception:
        return None


def fail(msg):
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, msg, "Ark", 0x10)
    except Exception:
        print(msg)
    os._exit(1)


def remove_leftovers():
    """The exe replaced by the last update stays locked until its old process has exited: keep trying for 2 minutes."""
    for _ in range(24):
        left = [p for p in (sys.executable + ".old", sys.executable + ".new") if os.path.exists(p)]
        for p in left:
            try:
                os.remove(p)
            except OSError:
                pass
        if not left:
            return
        time.sleep(5)


def port_free(port):
    """Nothing is listening on this port (checked on both the loopback and the any-address, as Windows allows overlaps)."""
    import socket
    for host in ("127.0.0.1", "0.0.0.0"):
        s = socket.socket()
        try:
            s.bind((host, port))
        except OSError:
            return False
        finally:
            s.close()
    return True


def main():
    p = sys.executable.lower()
    if getattr(sys, "frozen", False) and "\\temp\\" in p and ".zip" in p:
        fail("Ark is running from inside the zip file.\n\nRight-click the zip, Extract All, pick a permanent folder "
             "(for example C:\\Ark) and run it from there. Windows deletes that folder's contents later.")
    if BACKGROUND:                                # restarted by an uploaded update: the old copy exits by itself in a second
        for _ in range(50):
            if running() is None:
                break
            time.sleep(0.2)
    threading.Thread(target=remove_leftovers, daemon=True).start()
    global PORT
    for _ in range(10):                           # another program on 8920: move to 8921, 8922... by itself
        old = running()
        if old and old[0] == "Ark" or old is None and port_free(PORT):
            break
        PORT += 1
    else:
        fail(f"Ark could not find a free port between {PORT - 10} and {PORT - 1}. Close some programs and try again.")
    if old and (old[1] == server.VERSION or (old[1] or "") > server.VERSION):   # same or NEWER build running: just show it
        open_window()
        return
    if old:                                       # older Ark running: ask it to quit, then take over
        try:
            key = server.quit_key() if os.path.exists(server.QUIT_KEY_FILE) else ""
            urllib.request.urlopen(urllib.request.Request(f"{url()}/api/quit", data=json.dumps({"key": key}).encode(),
                                                          headers={"Content-Type": "application/json", "X-Ark": "1"}), timeout=3)
        except Exception:
            pass
        for _ in range(25):
            time.sleep(0.2)
            if running() is None:
                break
    server.quit_key()                             # make the key now, so the next version can take over from this one
    threading.Thread(target=server.serve, args=(PORT,), daemon=True).start()
    for _ in range(30):                           # never sit in the tray while serving nothing
        time.sleep(0.5)
        r = running()
        if r and r[1] == server.VERSION:
            break
    else:
        fail(f"Ark could not start: port {PORT} is in use by another program. Close it (or run Ark.exe {PORT + 1}) and try again.")
    if not BACKGROUND:
        open_window()
    try:
        import pystray
        from PIL import Image
        pystray.Icon("Ark", Image.open(os.path.join(server.ASSETS, "logo-64.png")), f"Ark {server.VERSION}",
                     menu=pystray.Menu(pystray.MenuItem("Open Ark", lambda: open_window(), default=True),
                                       pystray.MenuItem("Quit", lambda: os._exit(0)))).run()
    except Exception:
        while True:          # no tray available: keep serving until the process is killed
            time.sleep(3600)


if __name__ == "__main__":
    main()
