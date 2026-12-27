"""The dashboard with made-up machines, no Proxmox and no sign-in: python3 tests/demo.py [port]  (only on 127.0.0.1)"""
import math, os, sys, tempfile, time
from http.server import ThreadingHTTPServer
from pathlib import Path

os.environ.update(PVE_TOKEN_ID="x", PVE_TOKEN_SECRET="x", HOST="localhost", PVE_NODE="demo", DATA_DIR=tempfile.mkdtemp())
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import painel as p

G, now = 1 << 30, time.time()
net = lambda n, ip: f"name=eth0,bridge=vmbr0,firewall=1,gw=10.0.0.1,hwaddr=BC:24:11:00:00:{n:02X},ip={ip},type=veth"
CONF = {
    101: ("lxc", "vpn", True, {"cores": "1", "memory": "256", "swap": "0", "rootfs": "tank:subvol-101-disk-0,size=8G", "net0": net(1, "10.0.0.31/24")}, {}, ""),
    108: ("lxc", "docker", True, {"cores": "8", "memory": "10240", "swap": "3072", "rootfs": "local-lvm:vm-108-disk-0,size=80G", "mp0": "/tank/data,mp=/data",
                                  "mp1": "tank:subvol-108-disk-1,mp=/var/lib/a-very-long-mount-point,size=200G", "net0": net(8, "10.0.0.33/24"),
                                  "net1": net(9, "dhcp").replace("eth0", "eth1") + ",tag=20"}, {}, "# Docker\nMedia, documents and <b>home automation</b>. Updates run at night; see the runbook before restarting anything in here."),
    400: ("qemu", "router", True, {"cores": "4", "memory": "10240", "ostype": "l26", "agent": "1", "scsi0": "local-lvm:vm-400-disk-0,size=3G", "scsi1": "tank:vm-400-disk-1,size=4G", "scsi2": "tank:vm-400-disk-2,size=2G", "unused0": "tank:vm-400-disk-9", "net0": "virtio=BC:24:11:00:00:40,bridge=vmbr0", "net1": "virtio=BC:24:11:00:00:41,bridge=vmbr1"}, {"memory": "4096"}, ""),
    600: ("lxc", "test", False, {"cores": "2", "memory": "2048", "swap": "512", "rootfs": "tank:subvol-600-disk-0,size=16G", "net0": net(6, "dhcp")}, {}, "Only for tests"),
}
p.read_conf = lambda kind, v: (dict(CONF[v][3]), dict(CONF[v][4]))
p.bridges = lambda: ["vmbr0", "vmbr1"]
p.ct_memory = lambda v: {101: (90 << 20, 0), 108: (5 * G, 1200 << 20)}.get(v, (None, None))
notes = {v: c[5] for v, c in CONF.items()}
real = p.details
p.details = lambda k, v, on: {**real(k, v, on), "notes": p.first_notes("#" + p.quote(notes[v]))}


VM_BOXES = [{"kind": "docker", "name": f"{g}-{n}", "st": "up", "n": 3, "unit": "hour", "on": True, "bad": False, "group": g, "health": None} for g, n in (("mail", "smtp"), ("mail", "imap"), ("mail", "db"), ("proxy", "web"))] + [
    {"kind": "docker", "name": "mail-antivirus", "st": "ago", "n": 2, "unit": "day", "on": False, "bad": False, "group": "mail", "health": None}]


def fill():
    l = []
    for v, (kind, name, on, conf, new, _) in CONF.items():
        c, used = p.details(kind, v, on), {101: .4, 108: .52, 400: .97}.get(v, 0)
        mem = c["ram"]["memory"] << 20
        l.append({**p.hardware(kind, v, on), "id": v, "type": kind, "name": name, "status": "running" if on else "stopped", "paused": None, "canResume": False, "canHibernate": kind == "qemu",
                  "lock": None, "cpu": .07 * on, "cpus": int(conf["cores"]), "mem": int(mem * used), "maxmem": mem, "memHost": v == 400, "disk": 20 * G if on and kind == "lxc" else None,
                  "maxdisk": 80 * G, "uptime": 90000 * on, "ip": None, "conf": {**c, "snapshots": len(SNAPS.get(v, []))}, "swap": p.ct_memory(v)[1], "maxswap": (c["ram"]["swap"] or 0) << 20 if kind == "lxc" else None})
    p.boxes[400] = [i for i in VM_BOXES if i["on"]]
    p.state.update(guests=l, updated=time.time(), node={"name": "demo", "cpu": .1, "cpus": 16, "model": "Demo CPU", "mem": 30 * G, "maxmem": 64 * G, "swap": 0, "maxswap": 8 * G, "disk": 20 * G,
                   "maxdisk": 90 * G, "uptime": 900000, "load": ["0.5", "0.4", "0.3"], "version": "9.3", "kernel": "7.0", "temp": 45, "fan": [1830, 3230]})
    p.state["storages"] = [{"name": n, "kind": "x", "used": 300 * G, "total": 800 * G, "ok": True} for n in ("local-lvm", "tank")]


def as_root(method, path, **o):
    if "/config" not in path or method != "set":
        raise p.Refuse("proxmox", detail="demo: " + path)
    v = int(path.split("/")[4])
    o.pop("digest", None)
    if "description" in o or o.get("delete") == "description":
        notes[v] = o.get("description", "")
        return
    kind, _, on, cur, new, _ = CONF[v]
    for k, x in o.items():
        if kind == "qemu" and on and k in ("memory", "cores", "sockets", "balloon"):
            new.pop(k, None) if cur.get(k) == str(x) else new.update({k: str(x)})
        else:
            cur[k] = str(x)


def processes(v):
    if v == 400:
        raise p.Refuse("procagent")
    now, names = time.time(), ["postgres: writer process", "/usr/bin/python3 -m app.worker --queue mail", "nginx: worker process", "/usr/lib/systemd/systemd-journald", "/usr/bin/node /srv/app/server.js --port 3000",
                               "redis-server 127.0.0.1:6379", "/usr/sbin/sshd -D", "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock", "/usr/sbin/cron -f"]
    rows = [{"pid": 100 + i * 37, "ppid": 1, "user": ("root", "www-data", "app")[i % 3], "cpu": round(max(0, 60 / (i + 1) - 2 + (now + i) % 3), 1) if i < 25 else 0, "mem": (i * 7919 % 500 + 4) << 20, "threads": i % 9 + 1,
             "state": "R" if i < 2 else "S", "time": 9000 / (i + 1), "start": now // 3600 * 3600 - i * 600, "name": p.proc_name(names[i % 9], ""), "cmd": names[i % 9], "where": (None, 101, 108)[i % 3] if not v else None, "kind": "docker" if v == 108 else "service", "unit": ("photos", "music", "films", "updater")[i % 4] if v == 108 else ("ssh", "cron")[i % 2]} for i in range(380 if not v else 42)]
    return {"now": now, "every": 3, "units": True, "rows": rows}


p.processes = processes


def upid(kind, v, n):
    return f"UPID:demo:0000{n:04X}:00000001:00000001:{kind}:{v}:root@pam:"


def pve(method, path, data=None, **k):
    if path.endswith("/snapshot"):
        return [{"name": "current"}, *SNAPS.get(int(path.split("/")[4]), [])]
    if path.endswith("/storage"):
        return [{"storage": "local-lvm", "type": "lvmthin"}, {"storage": "tank", "type": "zfspool"}]
    if "/rrddata" in path:
        step, n = {"hour": (60, 60), "day": (60, 1440), "week": (1800, 336), "month": (1800, 1440)}[path.split("timeframe=")[1].split("&")[0]]
        t1 = int(time.time()) // step * step
        return [{"time": t, "netin": 9e5 * (1.3 + math.sin(t / 9000)) + t * 7919 % 400000, "netout": 5e5 * (1.2 + math.cos(t / 14000)) + t * 104729 % 300000}
                if not (step == 60 and 20000 < t1 - t < 26000) else {"time": t} for t in range(t1 - step * n, t1 + 1, step)]
    if path.endswith("/config"):
        return {"description": notes[int(path.split("/")[4])], "digest": "abc"}
    if "/tasks?" in path:
        v = int(path.split("vmid=")[1].split("&")[0])
        return [] if v == 101 else [{"upid": upid(t, v, i), "type": t, "user": "root@pam", "starttime": int(now - s), **({"endtime": int(now - s + d), "status": st} if d else {})}
                                    for i, (t, s, d, st) in enumerate((("vzdump", 60, 0, ""), ("vzstart", 4000, 3, "OK"), ("vzdump", 90000, 400, "command 'vzdump' failed: exit code 1"), ("othertask", 99999, 9, "WARNINGS: 1")))]
    if path.endswith("/status") and "/tasks/" in path:
        return {"status": "running", "exitstatus": None} if "00000000:" in path or "%3A00000000%3A" in path else {"status": "stopped", "exitstatus": "OK"}
    if "/log?" in path:
        return [{"n": i, "t": f"INFO: line {i} <b>"} for i in range(1, 60)]
    if path.endswith("/status"):
        return {"cpuinfo": {"cpus": 16}}
    raise p.PveError("demo")


SNAPS = {101: [{"name": "before-update", "snaptime": int(now - 90000), "description": "Before the big update"}], 400: [{"name": "clean", "snaptime": int(now - 9e6), "vmstate": 1}]}
p.backups.update(read={"pbs": now - 9000}, names=["pbs"], when=9e18, **({"off": ["pbs"]} if os.environ.get("OFF") else {}), list=[{"vol": f"pbs:backup/{'vm' if CONF[v][0] == 'qemu' else 'ct'}/{v}/{n}", "vmid": v, "kind": CONF[v][0], "storage": "pbs", "time": now - 86400 * n - 5000, "size": 21 * G + n * 10**8,
                 "text": CONF[v][1], "keep": n == 2} for v in (108, 400, 600) for n in range(3)] + [{"vol": "pbs:backup/ct/100/0", "vmid": 100, "kind": "lxc", "storage": "pbs", "time": 1, "size": 1, "text": "", "keep": False}])
p.taken, p.answers = lambda: set(CONF), lambda ip: ip.endswith(".77")
p.backup_conf = lambda vol: dict(CONF[int(vol.split("/")[2])][3])
p.stores = lambda c: [] if c == "backup" and os.environ.get("OFF") else [{"name": n, "free": 300 * G, "total": 800 * G} for n in (("pbs",) if c == "backup" else ("local-lvm", "tank"))]
p.is_on = lambda g: g["status"] == "running"
INSIDE = Path(__file__).with_name("inside.txt").read_text()
own_disk = p.own_disk


def read_disk(vmid, disk, inside=True):
    g, c, conf = own_disk(vmid, disk)
    on = g["status"] == "running"
    out = {**c, "on": on, "why": None if on else "off", "free": 300 * G, "vols": []}
    if g["type"] == "lxc":
        return {**out, "why": None, "vols": [{"id": disk, "name": c["at"], "at": c["at"], "fs": "", "size": c["size"], "used": 5 * G if on else None, "lv": False, "why": None}]}
    return {**out, **p.inside_disk(INSIDE, disk, c["size"])}


p.read_disk = read_disk
p.feature = lambda g, name: g["id"] != 108


def long_task(vmid, what, steps, new=None, folders=None):
    """Takes 4 seconds and really does the snapshots."""
    w = p.work["w%d" % len(p.work)] = {"id": "w%d" % len(p.work), "vmid": vmid, "what": what, "new": new, "start": time.time(), "end": None, "error": None}
    print("steps:", steps, flush=True)

    def done():
        l, o = SNAPS.setdefault(vmid, []), dict(zip(steps[0][3::2], steps[0][4::2]))
        if what == "snapshot":
            l.append({"name": o["--snapname"], "snaptime": int(time.time()), "description": o.get("--description", "")})
        if what == "delsnapshot":
            l[:] = [x for x in l if x["name"] != steps[0][2].rsplit("/", 1)[1]]
        if what == "drop":
            CONF[vmid][3].pop(steps[0][-1], None)
        if what == "move":
            cur, key = CONF[vmid][3], steps[0][4]
            old, to = cur[key].split(",")[0], steps[0][6]
            cur[key] = cur[key].replace(old.split(":")[0] + ":", to + ":", 1)
            cur["unused0"] = old
        if what == "grow" and steps[0][0] == "pvesh":
            cur, key, n = CONF[vmid][3], steps[0][4], int(steps[0][6][1:-1])
            cur[key] = p.re.sub(r"size=(\d+)G", lambda m: f"size={int(m[1]) + n}G", cur[key])
        w.update(end=time.time(), error="unexpected status" if what == "backup" else None)
    p.threading.Timer(4, done).start()
    return {"id": w["id"]}


p.long_task = long_task
p.as_root, p.pve, p.refresh = as_root, pve, fill
p.privs = lambda user: ((frozenset(p.NEEDED | {x for v in p.EXTRA.values() for x in v[1::2]}),) * 4)


KEY = "ssh-ed25519 " + p.base64.b64encode(b"k" * 51).decode()
p.scan_key, p.ssh_run, p.close_ssh = lambda s: KEY, lambda *a, **k: None, lambda s: None
p.public_key = lambda: KEY + " proxmox-dashboard"
p.shell_cmd = lambda i: ["sh", "-c", f"echo root@demo-{i}; exec sh"]
p.console_cmd = lambda s, auth: ["sh", "-c", f"echo {s['user']}@{s['host']}; exec sh"]


def fake_pct(v, *cmd, timeout=20):
    """Stopping takes a second and shows on the card; the machine goes off at the end."""
    if cmd[:2] in (("docker", "stop"), ("docker", "start")):
        time.sleep(1)
        for i in p.inner[v]["items"]:
            if i["name"] == cmd[2]:
                on = cmd[1] == "start"
                i.update(on=on, st="up" if on else "exited")
    return p.subprocess.CompletedProcess(cmd, 0, "", "")


def fake_power(v, action):
    kind, name, _, *rest = CONF[v]
    CONF[v] = (kind, name, action != "shutdown", *rest)
    fill()


p.pct, p.guest_action, p.inspect = fake_pct, fake_power, lambda v: None


class Demo(p.H):
    allowed = lambda self: True
    session = lambda self: ("x", "demo@pve")

    def do_GET(self):
        if self.path == "/api/state":
            fill()
            now = int(time.time())
            for t in range(max(now - 600, p.history[-1][0] + 5 if p.history else 0), now + 1, 5):   # invented live readings
                p.history.append([t, 9e5 * (1.3 + math.sin(t / 60)) + t * 7919 % 400000, 5e5 * (1.2 + math.cos(t / 90)) + t * 104729 % 300000])
        if self.path == "/api/host/cpu":
            p.host_cpu["cpu"] = .1 + time.time() % 10 / 40
        super().do_GET()


fill()
p.inner.update({400: p.vm_inner(VM_BOXES), 101: {"items": [], "custom": False, "error": None}, 108: {"custom": False, "error": None, "items": [
    {"kind": "docker", "name": n, "st": "active", "on": True, "bad": False, "group": "media", "text": "", "health": ""} for n in ("photos", "music", "films")] + [
    {"kind": "docker", "name": "updater", "st": "inactive", "on": False, "bad": False, "group": None, "text": "", "health": ""}] + [
    {"kind": "service", "name": n, "st": "active", "on": True, "bad": False, "group": None, "text": "", "health": ""} for n in ("ssh", "cron")]}})
p.SETTINGS.mkdir(parents=True, exist_ok=True)
MEDIA = [{"vmid": 108, "kind": "docker", "name": n} for n in ("photos", "music", "films")]
p.stack_action("/api/stacks", {"name": "Media", "items": MEDIA})
p.stack_action("/api/stacks", {"name": "Everything at home", "items": [*MEDIA, {"vmid": 108, "kind": "docker", "name": "updater"}, {"vmid": 108, "kind": "service", "name": "cron"}]})
p.stack_action("/api/stacks", {"name": "Off at night", "items": MEDIA[1:], "sched": True, "on": True, "rules": [
    {"action": "stop", "at": "23:00", "days": [6, 0, 1, 2, 3]}, {"action": "start", "at": "07:00", "days": [0, 1, 2, 3, 4]}, {"action": "start", "at": "09:30", "days": [5, 6]}]})
p.HEAT_PCT = p.DATA / "max_perf_pct"
p.DATA.mkdir(parents=True, exist_ok=True)
p.HEAT_PCT.write_text("60")
p.heat = p.clean_heat({**p.NO_HEAT, "on": True, "profiles": [{"name": "Gentle", "temp": 59, "rps": None, "down": [[90, 5], [80, 5], [70, 5], [60, 5]]},
                                                            {"name": "Strong", "temp": 63, "rps": 50, "down": [[60, 5], [50, 5], [40, 10]]}]})
p.heat_now = {**p.COOL, "limit": 60, "by": "Gentle"}
p.cpu_clock = lambda: {"mhz": 2300 + int(time.time() * 97) % 400, "maxmhz": 4500, "limit": p.heat_now["limit"] if p.heat["on"] else None, "limitBy": p.heat_now["by"]}
if __name__ == "__main__":
    p.threading.Thread(target=p.poll_agenda, daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1", int((sys.argv[1:] or ["8099"])[0])), Demo).serve_forever()
