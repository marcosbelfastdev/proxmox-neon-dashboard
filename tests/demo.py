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
    101: ("lxc", "web", True, {"cores": "1", "memory": "256", "swap": "0", "rootfs": "tank:subvol-101-disk-0,size=8G", "net0": net(1, "10.0.0.31/24")}, {}, ""),
    104: ("lxc", "backup-server", True, {"cores": "2", "memory": "2048", "swap": "0", "rootfs": "tank:subvol-104-disk-0,size=16G", "net0": net(4, "10.0.0.34/24")}, {}, ""),
    105: ("lxc", "old-backups", False, {"cores": "2", "memory": "2048", "swap": "0", "rootfs": "tank:subvol-105-disk-0,size=16G", "net0": net(5, "10.0.0.35/24")}, {}, ""),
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
        own = [d for d in c["disks"] if "storage" in d]
        l[-1]["disks"] = [] if not on else [{"id": d["id"], "at": [d["at"]], "size": d["size"], "used": [20 * G, 41 * G][n], "total": [80 * G, d["size"]][n], "how": "guest"} for n, d in enumerate(own)] if kind == "lxc" else [
            {**d, "used": [int(1.2 * G), 180 << 20, None][n], "total": d["size"], "how": ["guest", "written", None][n], "at": [["/", "/boot/efi"], [], []][n]} for n, d in enumerate(own)]
    p.boxes[400] = [i for i in VM_BOXES if i["on"]]
    p.state.update(guests=l, updated=time.time(), node={"name": "demo", "cpu": .1, "cpus": 16, "model": "Demo CPU", "mem": 30 * G, "maxmem": 64 * G, "swap": 0, "maxswap": 8 * G, "disk": 20 * G,
                   "maxdisk": 90 * G, "uptime": 900000, "load": ["0.5", "0.4", "0.3"], "version": "9.3", "kernel": "7.0", "temp": 45, "fan": [1830, 3230]})
    p.state["storages"] = [{"name": n, "kind": "x", "used": 300 * G, "total": 800 * G, "ok": True} for n in ("local-lvm", "tank")]


JOBS = {
    "nightly": {"id": "nightly", "type": "vzdump", "comment": "Every night", "schedule": "02:30", "storage": "pbs", "vmid": "101,108", "enabled": 1, "mode": "snapshot", "compress": "zstd", "node": "demo",
                "prune-backups": {"keep-last": "7", "keep-weekly": "4", "keep-monthly": "2"}, "notes-template": "{{guestname}}", "notification-mode": "notification-system", "fleecing": {"enabled": "1", "storage": "local-lvm"}},
    "router": {"id": "router", "type": "vzdump", "comment": "Router, once a week", "schedule": "sat 04:10", "storage": "pbs", "vmid": "400", "enabled": 1, "mode": "snapshot", "exclude-path": ["/var/cache/*", "/tmp/a b"],
               "performance": {"max-workers": "4"}, "bwlimit": "51200", "script": "/usr/local/bin/hook.sh", "quiet": 1},
    "monthly-usb": {"id": "monthly-usb", "type": "vzdump", "schedule": "sat *-*-1..7 05:00", "storage": "usb-disk", "all": 1, "exclude": "600", "enabled": 0, "mode": "stop", "notes-template": "{{guestname}}\\nmonthly"},
}
STORES = [{"storage": "local-lvm", "type": "lvmthin", "content": "images,rootdir"}, {"storage": "tank", "type": "zfspool", "content": "images,rootdir"},
          {"storage": "pbs", "type": "pbs", "content": "backup", "server": "backup.example.com", "datastore": "home", "prune-backups": "keep-all=1", "encryption-key": "1"},
          {"storage": "usb-disk", "type": "dir", "content": "backup", "path": "/mnt/usb", "prune-backups": "keep-last=2"},
          {"storage": "office", "type": "nfs", "content": "backup,iso", "server": "10.0.0.9", "export": "/volume1/proxmox", "path": "/mnt/pve/office", "disable": 1}]
RUNS = {}    # upid -> (start, machines, storage, stopped at)
OLD = [("nightly", 30000, 900, "OK"), ("router", 200000, 700, "job errors")]


def job_ids(j):
    out = {int(x) for x in str(j.get("exclude") or "").split(",") if x}
    return [v for v in CONF if v not in out] if j.get("all") else [int(x) for x in str(j.get("vmid") or "").split(",") if x]


def run_log(up):
    """A backup that takes 12 seconds for each machine."""
    t0, ids, store, cut = RUNS[up]
    l, at = [f"INFO: starting new backup job: vzdump {' '.join(map(str, ids))} --storage {store} --mode snapshot"], (cut or time.time()) - t0 - 2
    for v in ids:
        if at < 0:
            break
        kind = CONF[v][0]
        l += [f"INFO: Starting Backup of VM {v} ({kind})", f"INFO: {'VM' if kind == 'qemu' else 'CT'} Name: {CONF[v][1]}", "INFO: backup mode: snapshot"]
        for i in range(1, min(12, int(at) + 1)):
            l.append(f"INFO:  {i * 8}% ({i * 1.6:.1f} GiB of 20.0 GiB) in {i}s, read: 1.6 GiB/s, write: 70.2 MiB/s" if kind == "qemu" else f"INFO: processed {i * 1.7:.3f} GiB in {i}s, uploaded {i / 9:.3f} GiB")
        if at >= 12:
            l += [f"INFO: Finished Backup of VM {v} (00:00:12)", f"INFO: Backup finished at {time.strftime('%F %T')}"]
        at -= 12
    done = not cut and at >= 0
    return l + (["INFO: Backup job finished successfully", "TASK OK"] if done else ["TASK ERROR: interrupted by signal"] if cut else []), "OK" if done else "interrupted by signal" if cut else None


def backup_api(method, path, o):
    """The parts of Proxmox's API the Backup tab uses; None when the path is for someone else."""
    path, _, q = path.partition("?")
    if path == "/cluster/backup":
        if method == "create":
            JOBS[o["id"]] = {"type": "vzdump", **{k: v for k, v in o.items()}}
        return [{**j, "next-run": int(time.time()) // 86400 * 86400 + 86400 + 19800 + 9000 * i} for i, j in enumerate(JOBS.values())]
    if path.startswith("/cluster/backup/"):
        i = path.split("/")[3]
        if path.endswith("/included_volumes"):
            return {"children": [{"id": v, "name": CONF[v][1], "type": CONF[v][0], "children": []} for v in job_ids(JOBS[i]) if v in CONF]}
        if method == "delete":
            del JOBS[i]
        for k in o.pop("delete", "").split(","):
            JOBS.get(i, {}).pop(k, None)
        JOBS.get(i, {}).update(o)
        return {}
    if path == "/storage":
        return STORES
    if path == "/pools":
        return []
    if path == "/nodes":
        return [{"node": "demo", "status": "online"}]
    if path == "/nodes/demo/storage" and "content=backup" in q:
        return [{"storage": s["storage"], "active": 1, "used": 300 * G, "total": 800 * G} for s in STORES if "backup" in s["content"] and not s.get("disable")]
    if path.startswith("/cluster/jobs/schedule-analyze"):
        if "bad" in q:
            raise p.PveError("bad")
        return [{"timestamp": int(now) // 86400 * 86400 + 86400 * i + 19800} for i in range(1, 6)]
    if path == "/nodes/demo/tasks" and "vmid=" not in q:
        live = [{"upid": u, "type": "vzdump", "id": "", "starttime": int(r[0]), "user": "root@pam", **({"endtime": int(time.time()), "status": run_log(u)[1]} if run_log(u)[1] else {})} for u, r in RUNS.items()]
        if "source=active" in q:
            return [t for t in live if "endtime" not in t]
        return live + [{"upid": f"UPID:demo:0000000{n}:00000001:00000001:vzdump::root@pam:", "type": "vzdump", "id": "", "user": "root@pam", "starttime": int(now - s), "endtime": int(now - s + d), "status": st} for n, (_, s, d, st) in enumerate(OLD, 1)]
    up = p.unquote(path.split("/")[4]) if "/tasks/" in path else None
    if method == "delete" and up in RUNS:
        RUNS[up] = (*RUNS[up][:3], time.time())
        return {}
    if up in RUNS or up and ":vzdump::" in up:
        if up in RUNS:
            l, st = run_log(up)
        else:
            j, _, _, st = OLD[int(up.split(":")[2]) - 1]
            ids = job_ids(JOBS[j]) if j in JOBS else [108]
            l = [f"INFO: starting new backup job: vzdump {' '.join(map(str, ids))} --storage pbs --mode snapshot"]
            for v in ids:
                l += [f"INFO: Starting Backup of VM {v} ({CONF[v][0]})", f"INFO: Finished Backup of VM {v} (00:07:12)" if st == "OK" else f"ERROR: Backup of VM {v} failed - connection to the backup server timed out"]
        if path.endswith("/status"):
            return {"status": "stopped" if st else "running", "exitstatus": st, "starttime": int(RUNS[up][0] if up in RUNS else now - OLD[int(up.split(":")[2]) - 1][1]), "user": "root@pam"}
        at = int(q.split("start=")[1].split("&")[0])
        return [{"n": i, "t": x} for i, x in enumerate(l, 1)][at:at + 1000]
    return None


def as_root(method, path, **o):
    if (got := backup_api(method, path, o)) is not None:
        return got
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
    if (got := backup_api(method, path, {})) is not None:
        return got
    if path.endswith("/snapshot"):
        return [{"name": "current"}, *SNAPS.get(int(path.split("/")[4]), [])]
    if path.endswith("/storage"):
        return [{"storage": "local-lvm", "type": "lvmthin"}, {"storage": "tank", "type": "zfspool"}]
    if "/rrddata" in path:
        step, n = {"hour": (60, 60), "day": (60, 1440), "week": (1800, 336), "month": (1800, 1440)}[path.split("timeframe=")[1].split("&")[0]]
        t1 = int(time.time()) // step * step
        return [{"time": t, "netin": 9e5 * (1.3 + math.sin(t / 9000)) + t * 7919 % 400000, "netout": 5e5 * (1.2 + math.cos(t / 14000)) + t * 104729 % 300000, "cpu": .05 + .03 * math.sin(t / 7000) + t * 7919 % 400 / 1e4}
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


def long_task(vmid, what, steps, new=None, folders=None, **more):
    """Takes 4 seconds and really does the snapshots."""
    w = p.work["w%d" % len(p.work)] = {"id": "w%d" % len(p.work), "vmid": vmid, "what": what, "new": new, "start": time.time(), "end": None, "error": None, **more}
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
        w.update(end=time.time(), error=None)
    if what in ("backup", "job"):    # it shows up in Proxmox a moment later, and is followed there
        o = dict(zip(steps[0][3::2], steps[0][4::2]))
        ids = [vmid] if vmid else job_ids(JOBS[more["job"]])
        up = f"UPID:demo:0000F{len(RUNS):03X}:00000001:{int(time.time()):08X}:vzdump:{vmid or ''}:root@pam:"

        def begin():
            RUNS[up] = (time.time(), ids, o.get("--storage", "pbs"), None)
            while not (st := run_log(up)[1]):
                time.sleep(.5)
            w.update(end=time.time(), error=None if st == "OK" else st)
        p.threading.Timer(1, begin).start()
        return {"id": w["id"]}
    p.threading.Timer(4, done).start()
    return {"id": w["id"]}


p.long_task = long_task
p.as_root, p.pve, p.refresh = as_root, pve, fill
p.privs = lambda user: ((frozenset(p.NEEDED | {x for v in p.EXTRA.values() for x in v[1::2]}),) * 5)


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
            for l, k in ((p.history, 'net'), (p.cpu_log, 'cpu')):
                if not p.watch[k]:
                    l.clear()
            for t in range(max(now - 600, p.cpu_log[-1][0] + 4 if p.cpu_log else 0), now + 1, 4) if p.watch['cpu'] else ():
                p.cpu_log.append([t, .06 + .035 * math.sin(t / 50) + t * 7919 % 400 / 1e4])
        if self.path == "/api/host/cpu":
            p.host_cpu["cpu"] = .1 + time.time() % 10 / 40
        super().do_GET()


fill()
p.pbs_at["backup.example.com:8007"] = 104
p.pbs[105] = {"version": "3.4.1", "read": now - 900000, "error": None, "tried": now, "stores": [{"name": "photos-2019", "path": "/mnt/old", "s3": None, "bucket": None, "used": 90 * G, "total": 500 * G, "full": None, "error": None,
    "gc": {"end": now - 950000, "status": "OK", "next": None, "disk": None, "data": None}}], "s3": [], "remotes": [], "sync": [], "verify": [], "prune": [], "failed": []}
p.pbs[104] = {"version": "4.2.1", "read": now - 7000, "error": None, "tried": now, "stores": [
    {"name": "home", "path": "/mnt/cache/home", "comment": "In the cloud", "s3": "cloud", "bucket": "home-backups", "used": 41 * G, "total": 120 * G, "full": None, "error": None,
     "gc": {"end": now - 50000, "status": "OK", "next": None, "disk": 260 * G, "data": 1900 * G}},
    {"name": "archive", "path": "/mnt/big/archive", "s3": None, "bucket": None, "used": 700 * G, "total": 800 * G, "full": None, "error": None, "gc": {"end": None, "status": None, "next": None, "disk": None, "data": None}}],
    "s3": [{"id": "cloud", "endpoint": "s3.example.com", "port": 443}], "remotes": [{"name": "friend", "host": "pbs.friend.example"}],
    "sync": [{"id": "s1", "store": "home", "remote": "friend", "remote-store": "from-home", "sync-direction": "push", "schedule": "daily", "last-run-endtime": int(now - 40000), "last-run-state": "OK"}],
    "verify": [{"id": "v1", "store": "home", "schedule": "weekly"}], "prune": [], "failed": [{"worker_type": "garbage_collection", "worker_id": "home", "starttime": int(now - 300000), "status": "failed to reach bucket: No route to host"}]}
p.inner.update({400: p.vm_inner(VM_BOXES), **{i: {"items": [], "custom": False, "error": None} for i in (101, 104)}, 108: {"custom": False, "error": None, "items": [
    {"kind": "docker", "name": n, "st": "active", "on": True, "bad": False, "group": "media", "text": "", "health": ""} for n in ("photos", "music", "films")] + [
    {"kind": "docker", "name": "updater", "st": "inactive", "on": False, "bad": False, "group": None, "text": "", "health": ""}] + [
    {"kind": "service", "name": n, "st": "active", "on": True, "bad": False, "group": None, "text": "", "health": ""} for n in ("ssh", "cron", "notes")]}})
p.units_now[108] = {n: ("", "active", "running") for n in ("ssh", "cron", "notes")}
p.SETTINGS.mkdir(parents=True, exist_ok=True)
(p.SETTINGS / "avisos.json").write_text('{"*/cron": {"en-US": "Scheduled work stops while this is off.", "pt-BR": "As tarefas agendadas param enquanto isto estiver parado."}}')
MEDIA = [{"vmid": 108, "kind": "docker", "name": n} for n in ("photos", "music", "films")]
p.stack_action("/api/stacks", {"name": "Media", "items": MEDIA})
p.stack_action("/api/stacks", {"name": "Everything at home", "items": [*MEDIA, {"vmid": 108, "kind": "docker", "name": "updater"}, {"vmid": 108, "kind": "service", "name": "cron"}]})
p.stack_action("/api/stacks", {"name": "Off at night", "items": MEDIA[1:], "sched": True, "on": True, "rules": [
    {"action": "stop", "at": "23:00", "days": [6, 0, 1, 2, 3]}, {"action": "start", "at": "07:00", "days": [0, 1, 2, 3, 4]}, {"action": "start", "at": "09:30", "days": [5, 6]}]})
p.save_machine("demo", {"id": 101, "on": True, "rules": [{"action": "stop", "at": "23:30", "days": [0, 1, 2, 3, 4, 5, 6]}, {"action": "start", "at": "06:30", "days": [0, 1, 2, 3, 4, 5, 6]}, {"action": "reboot", "at": "12:00", "days": [6]}], "yield": False, "hold": 10, "near": 10})
PORTS = {"photos": [(8096, 8096, None, "lan", "http", ["https://photos.example.com:443", "http://10.0.0.33:8096"]), (8443, 8920, None, "lan", "https", ["https://10.0.0.33:8443"]), (None, 5432, "172.18.0.2", "inside", "other", [])],
         "notes": [(8081, 8081, "127.0.0.1", "local", "http", ["https://notes.example.com"])], "music": [(13004, 4533, "127.0.0.1", "local", "http", ["https://music.example.com:443"]), (4000, 4000, None, "lan", "closed", [])], "films": [(None, 80, "172.18.0.4", "inside", "http", []), (22, 2222, None, "lan", "other", [])]}


def container_ports(vmid, name, kind="docker"):
    time.sleep(.6)
    i = next(i for i in p.inner[vmid]["items"] if i["name"] == name)
    l = [{"port": c, "proto": "tcp", "host": h, "ip": ip, "scope": sc, "kind": k if i["on"] else None, "urls": u} for h, c, ip, sc, k, u in PORTS.get(name, [])]
    return {"on": i["on"], "addr": "10.0.0.33", "ports": [*l, *([{"port": 51413, "proto": "udp", "host": 51413, "ip": None, "scope": "lan", "kind": None}] if l else [])]}


p.container_ports = container_ports
if not os.environ.get("NOAPPS"):
    GR = [p.app_action("/api/apps/grupo", {"name": n})["id"] for n in ("Media", "Work", "A group with quite a long name to see how it fits")]
    for n, u, c, port, g in (("Photos", "https://photos.example.com", "photos", 8096, GR[0]), ("Music", "https://music.example.com", "music", 13004, GR[0]), ("Films and series, the whole collection", "https://films.a-really-long-address.example.com:8443/library/home", "films", 80, GR[1]),
                             ("Updater", "http://10.0.0.33:9000", "updater", 9000, None), ("Old wiki", "http://10.0.0.33:9100", "wiki", 9100, None)):
        p.app_action("/api/apps", {"name": n, "url": u, "vmid": 108, "container": c, "port": port, "group": g, "more": ["http://10.0.0.33:8096", "https://a-long-name.media.example.com:8443/library"] if c == "photos" else []})
    p.app_action("/api/apps", {"name": "Schedules", "url": "https://cron.example.com", "vmid": 108, "service": "cron", "group": GR[1]})
    p.app_action("/api/apps", {"name": "Router", "url": "https://router.example.com", "more": ["http://10.0.0.1"], "group": GR[1]})
p.HEAT_PCT = p.DATA / "max_perf_pct"
p.DATA.mkdir(parents=True, exist_ok=True)
p.HEAT_PCT.write_text("60")
p.heat = p.clean_heat({**p.NO_HEAT, "on": True, "profiles": [{"name": "Gentle", "temp": 59, "rps": None, "down": [[90, 5], [80, 5], [70, 5], [60, 5]]},
                                                            {"name": "Strong", "temp": 63, "rps": 50, "down": [[60, 5], [50, 5], [40, 10]]}]})
p.heat_now = {**p.COOL, "limit": 60, "by": "Gentle"}
p.cpu_clock = lambda: {"mhz": 2300 + int(time.time() * 97) % 400, "maxmhz": 4500, "limit": p.heat_now["limit"] if p.heat["on"] else None, "limitBy": p.heat_now["by"]}
# made-up drives: one of the system, two of the "tank" pool and two on USB
ZP = {"tank": {"name": "tank", "trim": True, "auto": True, "month": False, "running": False, "last": int(now - 9 * 86400), "disks": 1},
      "vault": {"name": "vault", "trim": False, "auto": False, "month": False, "running": False, "last": None, "disks": 1}}
USB = {"u1": {"id": "u1", "name": "Portable SSD T7 (vault)", "size": 1000204886016, "space": {"used": 412 * 2**30, "total": 899 * 2**30}}, "u2": {"id": "u2", "name": "Backup drive with a very long model name", "size": 4000787030016, "space": {"used": 3350 * 2**30, "total": 3630 * 2**30}},
       "u3": {"id": "u3", "name": "Unformatted stick", "size": 16357785600}}
OUT, HID, WEEKLY = {}, set(), [True]


PROCS = [{"pid": 4821, "start": 1, "name": "rsync", "cmd": "rsync -a --delete /srv/files/ /mnt/usb/files/", "unit": None}, {"pid": 5120, "start": 2, "name": "smbd", "cmd": "/usr/sbin/smbd --foreground --no-process-group", "unit": "smbd.service"}]


def drive_page():
    d = lambda i, name, dev, size, tran, trim, pools=(), fs=(), **k: {"id": i, "name": name, "dev": dev, "size": size, "tran": tran, "usb": tran == "usb", "trim": trim, "pools": [ZP[x] for x in pools], "fs": list(fs), "groups": [], "system": False, "why": None, **k}
    l = [d("d1", "Demo NVMe 1TB", "nvme0n1", 1000204886016, "nvme", True, fs=[{"type": "ext4", "label": None, "at": ["/"]}, {"type": "vfat", "label": None, "at": ["/boot/efi"]}], system=True), d("d2", "Demo SATA SSD 2TB", "sda", 2000398934016, "sata", True, ["tank"]),
         d("u1", USB["u1"]["name"], "sdb", USB["u1"]["size"], "usb", False, ["vault"]), d("u2", USB["u2"]["name"], "sdc", USB["u2"]["size"], "usb", False, fs=[{"type": "ext4", "label": "copies", "at": ["/mnt/usb"]}])]
    return {"drives": [x for x in l if x["id"] not in OUT], "gone": list(OUT.values()), "job": p.drives["job"], "weekly": WEEKLY[0]}


def read_drives():
    p.drives.update(usb=[v for k, v in USB.items() if k not in OUT], gone=[v for k, v in OUT.items() if k not in HID])


def drive_action(path, d, user):
    if path.endswith("/trim"):
        if "weekly" in d:
            WEEKLY[0] = d["weekly"]
        elif d.get("pool"):
            ZP[d["pool"]].update({"running": True} if d["what"] == "now" else {d["what"]: d["on"]})
        return {"ok": True}
    if path.endswith("/encerrar"):   # smbd only gives in the second time
        gone = d["pid"] == 4821 or d["force"]
        PROCS[:] = [x for x in PROCS if x["pid"] != d["pid"] or not gone]
        return {"gone": gone}
    if path.endswith("/tirar"):
        HID.add(d["id"])
        read_drives()
        return {"ok": True}
    i, out = d["id"], path.endswith("/ejetar")

    def work(job):
        for x in ("close", "detach") if out else ("find", "open"):
            job.update(stage=x)
            time.sleep(2)
        OUT.update({i: {**USB[i], "at": int(time.time()), "here": False}}) if out else OUT.pop(i)
    p.drive_job(i, "eject" if out else "attach", USB[i]["name"], work)
    return {"ok": True}


p.apt.update(checked=int(now) - 5400, list=[
    {"name": "pve-manager", "title": "Proxmox Virtual Environment Management Tools", "text": "This package contains the Proxmox Virtual Environment management tools: the web interface and its services.", "old": "9.3.1", "new": "9.3.2", "origin": "Proxmox", "section": "admin", "size": 3482000, "disk": 9120000, "url": None},
    {"name": "openssl", "title": "Secure Sockets Layer toolkit - cryptographic utility", "text": "This package is part of the OpenSSL project's implementation of the SSL and TLS cryptographic protocols for secure communication over the Internet.", "old": "3.5.4-1~deb13u1", "new": "3.5.4-1~deb13u2", "origin": "Debian", "section": "utils", "size": 1490000, "disk": 2460000, "url": None},
    {"name": "proxmox-kernel-7.0", "title": "Latest Proxmox Kernel Image", "text": "This is a metapackage which will install the latest available proxmox kernel from the 7.0 series.", "old": "7.0.14-36", "new": "7.0.14-37", "origin": "Proxmox", "section": "admin", "size": 45776, "disk": 55296, "url": None},
    {"name": "proxmox-kernel-7.0.14-37-pve-signed", "title": "Proxmox Kernel Image (signed)", "text": "This package contains the linux kernel and initial ramdisk used for booting.", "old": None, "new": "7.0.14-37", "origin": "Proxmox", "section": "admin", "size": 118000000, "disk": 640000000, "url": None}])
LOG = []
NEW = {"text": "", "section": "libs", "size": 912000, "disk": 2400000, "url": None, "origin": "Debian"}
p.gapt.update({i: {"list": l, "checked": int(now) - 7200, "busy": False, "error": None, "job": None, "kernel": None, "restart": {"asked": False, "old": ["nginx", "cron"]} if i == 101 else None} for i, l in {
    101: [], 108: [{**NEW, "name": "libssl3t64", "title": "Secure Sockets Layer toolkit - shared libraries", "old": "3.5.4-1~deb13u1", "new": "3.5.4-1~deb13u2"},
                   {**NEW, "name": "docker-ce", "title": "Docker: the open-source application container engine", "old": "5:29.1.2-1", "new": "5:29.1.3-1", "origin": "Docker", "section": "admin"}]}.items()})


p.gapt[104] = {**p.gapt[101], "error": "Could not resolve deb.example.com", "restart": None}


def apt_action(path, d, user):
    n, u = d.get("name"), p.gapt[d["id"]] if d.get("id") else p.apt
    pick = [x for x in u["list"] if n in (None, x["name"])]
    if path.endswith("/plano"):
        return {"install": [{k: x[k] for k in ("name", "old", "new")} for x in pick], "remove": []}
    if path.endswith("/novidades"):
        return {"text": f"{n} ({pick[0]['new']}) trixie; urgency=medium\n\n  * fix a rare race when two tasks end at once\n\n  * update the translations\n\n -- Demo <demo@example.com>"}

    def work():
        if path.endswith("/buscar"):
            time.sleep(3)
            return u.update(busy=False, checked=int(time.time()))
        for x in pick:
            LOG.append(f"Unpacking {x['name']} ({x['new']}) ...")
            time.sleep(1.5)
        u["list"] = [x for x in u["list"] if x not in pick]
        u["restart"] = {"asked": True, "old": ["dockerd", "sshd"]}
        u["job"].update(on=False, code=0, end=int(time.time()))
    if path.endswith("/buscar"):
        u["busy"] = True
    else:
        LOG.clear()
        u["job"] = {"on": True, "name": n, "start": int(time.time()), "end": None, "code": None}
    p.threading.Thread(target=work, daemon=True).start()
    return {"ok": True}


p.apt_action, p.apt_page = apt_action, lambda user, i=0: {**(p.gapt[i] if i else p.apt), "log": "\n".join(LOG), "can": True, "every": 6}
p.drive_page, p.read_drives, p.drive_action = drive_page, read_drives, drive_action
p.drive_use = lambda i: {**USB[i], "guests": [{"id": 108, "name": "docker"}] if CONF[108][2] else [], "procs": PROCS if i == "u2" else [], "storages": ["usb-disk"], "pools": [], "mounts": []}
read_drives()
if __name__ == "__main__":
    p.threading.Thread(target=p.poll_agenda, daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1", int((sys.argv[1:] or ["8099"])[0])), Demo).serve_forever()
