"""Run with: python3 -m unittest discover -s tests   (no Proxmox needed)"""
import json, os, re, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from unittest import mock

os.environ.update(PVE_TOKEN_ID="x", PVE_TOKEN_SECRET="x", HOST="localhost", DATA_DIR=tempfile.mkdtemp())
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import painel as p

REAL_THREAD = p.threading.Thread

CT = "name=eth0,bridge=vmbr0,firewall=1,gw=10.0.0.1,hwaddr=BC:24:11:00:00:01,ip=10.0.0.5/24,mtu=1400,type=veth"
VM = "virtio=BC:24:11:00:00:02,bridge=vmbr0,firewall=1,queues=2"
G = 1 << 30


def flags(step):
    return {k[2:]: v for k, v in zip(step[3::2], step[4::2])}


class Base(unittest.TestCase):
    def setUp(self):
        self.calls, self.confs = [], {}
        for n, v in {"as_root": lambda *a, **k: self.calls.append((a, k)), "read_conf": lambda kind, v: self.confs.get(v, ({}, {})),
                     "bridges": lambda: ["vmbr0", "vmbr1"], "ct_memory": lambda v: (300 << 20, 50 << 20),
                     "is_on": lambda g: g["status"] == "running", "answers": lambda ip: ip == "10.0.0.77", "long_task": lambda *a, **k: self.calls.append((a, k)), "taken": lambda: {1, 2, 3, 150},
                     "stores": lambda c: [{"name": "tank", "free": 1, "total": 2}] if c != "backup" else [{"name": "pbs", "free": 1, "total": 2}]}.items():
            m = mock.patch.object(p, n, v)
            m.start()
            self.addCleanup(m.stop)
        p.state["node"] = {"maxmem": 64 * G}
        p.state["guests"] = [{"id": 1, "type": "lxc", "name": "a", "status": "running", "lock": None},
                             {"id": 2, "type": "qemu", "name": "b", "status": "running", "lock": None},
                             {"id": 3, "type": "lxc", "name": "c", "status": "stopped", "lock": None}]

    def refused(self, code, f, *a):
        with self.assertRaises(p.Refuse) as e:
            f(*a)
        self.assertEqual(e.exception.out["error"], code)
        self.assertEqual(self.calls, [])


class Memory(Base):
    def test_ct(self):
        p.set_memory(1, {"memory": 1024, "swap": 0 + 512})
        self.assertEqual(self.calls[0][1], {"memory": 1024, "swap": 512})

    def test_ct_below_use(self):
        self.refused("ramused", p.set_memory, 1, {"memory": 299, "swap": 512})
        self.refused("swapused", p.set_memory, 1, {"memory": 1024, "swap": 49})

    def test_stopped_ct_may_shrink(self):
        p.set_memory(3, {"memory": 64, "swap": 0})
        self.assertEqual(len(self.calls), 1)

    def test_bad_values(self):
        for m in (None, "1024", 1.5, True, 15, 64 * 1024 + 1):
            self.refused("ram", p.set_memory, 1, {"memory": m, "swap": 0})
        for s in (None, -1, "0", True):
            self.refused("ram", p.set_memory, 1, {"memory": 1024, "swap": s})

    def test_vm_balloon_follows_down(self):
        self.confs[2] = ({"memory": "4096", "balloon": "2048"}, {})
        p.set_memory(2, {"memory": 1024})
        self.assertEqual(self.calls[0][1], {"memory": 1024, "balloon": 1024})

    def test_vm_balloon_off_stays_off(self):
        self.confs[2] = ({"memory": "4096", "balloon": "0"}, {})
        p.set_memory(2, {"memory": 8192})
        self.assertEqual(self.calls[0][1], {"memory": 8192})

    def test_locked(self):
        p.state["guests"][0]["lock"] = "backup"
        self.refused("locked", p.set_memory, 1, {"memory": 1024, "swap": 0})


class Network(Base):
    def setUp(self):
        super().setUp()
        self.confs = {1: ({"net0": CT}, {}), 2: ({"net0": VM}, {}), 3: ({"net0": CT.replace("10.0.0.5", "10.0.0.6")}, {})}

    def ask(self, **k):
        return {"net": "net0", "was": CT, "bridge": "vmbr0", "vlan": None, "firewall": True, "ip": "10.0.0.5/24", "gw": "10.0.0.1", **k}

    def test_keeps_what_the_form_does_not_show(self):
        p.set_net(1, self.ask(bridge="vmbr1", vlan=20, firewall=False, ip="10.0.0.9/24"))
        v = self.calls[0][1]["net0"].split(",")
        self.assertEqual(set(v), {"name=eth0", "bridge=vmbr1", "tag=20", "gw=10.0.0.1", "hwaddr=BC:24:11:00:00:01", "ip=10.0.0.9/24", "mtu=1400", "type=veth"})

    def test_dhcp_drops_gateway(self):
        p.set_net(1, self.ask(ip="dhcp"))
        self.assertNotIn("gw=", self.calls[0][1]["net0"])

    def test_vm(self):
        p.set_net(2, {"net": "net0", "was": VM, "bridge": "vmbr1", "vlan": None, "firewall": True})
        self.assertEqual(self.calls[0][1]["net0"], "virtio=BC:24:11:00:00:02,bridge=vmbr1,firewall=1,queues=2")

    def test_refusals(self):
        self.refused("changed", p.set_net, 1, self.ask(was=CT + ",rate=1"))
        self.refused("nonet", p.set_net, 1, self.ask(net="net9"))
        self.refused("bridge", p.set_net, 1, self.ask(bridge="vmbr9"))
        self.refused("bridge", p.set_net, 1, self.ask(bridge="vmbr1,link_down=1"))
        for v in (0, 4095, "7", True):
            self.refused("vlan", p.set_net, 1, self.ask(vlan=v))
        for ip in ("10.0.0.5", "10.0.0.0/24", "10.0.0.255/24", "x", "10.0.0.5/24,gw=1.1.1.1", None):
            self.refused("ip", p.set_net, 1, self.ask(ip=ip))
        for gw in ("10.0.1.1", "x", "10.0.0.5"):
            self.refused("gw", p.set_net, 1, self.ask(gw=gw))
        self.refused("ipused", p.set_net, 1, self.ask(ip="10.0.0.6/24"))

    def test_same_gateway_outside_subnet_is_kept(self):
        raw = CT.replace("gw=10.0.0.1", "gw=172.16.0.1")
        self.confs[1] = ({"net0": raw}, {})
        p.set_net(1, self.ask(was=raw, gw="172.16.0.1", vlan=5))
        self.assertIn("gw=172.16.0.1", self.calls[0][1]["net0"])


    def test_refused_vm_change_is_not_left_pending(self):
        def as_root(*a, **k):
            self.calls.append((a, k))
            if "net0" in k:
                self.confs[2] = ({"net0": VM}, {"net0": k["net0"]})
                raise p.Refuse("proxmox", detail="hotplug")
        with mock.patch.object(p, "as_root", as_root), self.assertRaises(p.Refuse):
            p.set_net(2, {"net": "net0", "was": VM, "bridge": "vmbr1", "vlan": 7, "firewall": True})
        self.assertEqual(self.calls[1][1], {"revert": "net0"})

    def test_error_text(self):
        self.assertEqual(p.pvesh_error("400 Parameter verification failed.\nnet0: hotplug problem - x\n\npvesh set <api_path> [OPTIONS] [FORMAT_OPTIONS]\n"), "net0: hotplug problem - x")
        self.assertEqual(p.pvesh_error(""), "?")
        self.assertTrue(p.pvesh_error("tar: Permission denied\n" + "x" * 900 + " failed: exit code 2").startswith("tar: Permission denied; x"))
        self.assertTrue(p.pvesh_error("x" * 900 + " failed: exit code 2").endswith("failed: exit code 2"))

    def test_bridges(self):
        mock.patch.stopall()
        with mock.patch.object(p.glob, "glob", lambda _: [f"/sys/class/net/{n}/bridge" for n in ("vmbr0", "vmbr0v20", "fwbr1i0", "docker0", "br-0123456789ab", "lab")]):
            self.assertEqual(p.bridges(), ["lab", "vmbr0"])


    def test_address_that_answers(self):
        self.refused("iplive", p.set_net, 1, self.ask(ip="10.0.0.77/24"))


VOL = "pbs:backup/ct/1/2026-01-01T00:00:00Z"
VMVOL = "pbs:backup/vm/2/2026-01-01T00:00:00Z"
CONF = f"arch: amd64\nhostname: a\nmp0: /srv/x,mp=/x\nmp1: tank:d,mp=/y,size=1G,backup=1\nnet0: {CT}\nonboot: 1\nrootfs: tank:r,size=8G\nstartup: order=1\ntags: 0.5;web\n[s1]\nnet0: old\n"


class Copies(Base):
    def setUp(self):
        super().setUp()
        self.confs = {1: p.parse_conf(CONF), 2: ({"net0": VM, "scsi0": "tank:v,size=1G", "name": "b"}, {}), 3: ({"net0": CT.replace("10.0.0.5", "10.0.0.6"), "rootfs": "tank:z,size=1G", "hostname": "c", "onboot": "1"}, {})}
        p.backups.update(list=[{"vol": VOL, "vmid": 1, "kind": "lxc", "storage": "pbs"}, {"vol": VMVOL, "vmid": 2, "kind": "qemu", "storage": "pbs"}, {"vol": "pbs:backup/ct/100/x", "vmid": 100, "kind": "lxc", "storage": "pbs"}], when=9e18, names=["pbs"], read={"pbs": 1}, off=[])
        for n, v in {"IP_TAG_PREFIX": "10.0.", "backup_conf": lambda vol: p.parse_conf(CONF if vol == VOL else f"name: b\nnet0: {VM}\nscsi0: tank:v,size=1G\n")[0],
                     "can_copy": lambda g: True}.items():
            m = mock.patch.object(p, n, v)
            m.start()
            self.addCleanup(m.stop)

    def new(self, **k):
        return {"newid": 101, "name": "copy", "storage": "tank", "ips": {"net0": {"ip": "10.0.0.9/24", "gw": "10.0.0.1"}}, **k}

    def steps(self):
        return self.calls[0][0][2]

    def test_new_id_skips_old_backups(self):
        self.assertEqual(p.new_id(), 101)
        self.refused("idbackups", p.clone, 3, self.new(newid=100))
        self.refused("idused", p.clone, 3, self.new(newid=150))
        for i in (99, "101", None, True, 10**9):
            self.refused("newid", p.clone, 3, self.new(newid=i))

    def test_clone_ct(self):
        p.clone(3, self.new())
        a, b = self.steps()
        self.assertIn("/clone", a[2])
        self.assertEqual(flags(a), {"newid": "101", "hostname": "copy", "full": "1", "storage": "tank"})
        f = flags(b)
        self.assertEqual((b[1], f["onboot"]), ("set", "0"))
        self.assertIn("ip=10.0.0.9/24", f["net0"])
        self.assertNotIn("hwaddr", f["net0"])   # Proxmox makes a new one

    def test_clone_refusals(self):
        self.refused("stopfirst", p.clone, 1, self.new())
        self.refused("ipused", p.clone, 3, self.new(ips={"net0": {"ip": "10.0.0.6/24"}}))
        self.refused("ip", p.clone, 3, self.new(ips={}))
        self.refused("storage", p.clone, 3, self.new(storage="nope"))
        for n in ("", "-a", "a b", "x" * 64, "a;b", None):
            self.refused("newname", p.clone, 3, self.new(name=n))
        with mock.patch.object(p, "can_copy", lambda g: False):
            self.refused("nocopy", p.clone, 3, self.new())

    def test_clone_vm_unplugged(self):
        p.clone(2, self.new(unplug=True))
        f = flags(self.steps()[1])
        self.assertIn("link_down=1", f["net0"])
        self.assertEqual(flags(self.steps()[0])["name"], "copy")

    def test_restore_as_new(self):
        p.restore(1, {**self.new(), "vol": VOL, "over": False})
        a, b = self.steps()
        f = flags(a)
        self.assertEqual((f["vmid"], f["restore"], f["unique"], f["storage"], f["ostemplate"]), ("101", "1", "1", "tank", VOL))
        self.assertNotIn("force", f)
        g = flags(b)
        self.assertEqual(set(g["delete"].split(",")), {"mp0", "startup"})   # host folder is not shared with the original
        self.assertEqual(g["tags"], "0.9;web")

    def test_restore_over(self):
        d = {"vol": VOL, "over": True, "confirm": 1, "storage": "tank"}
        self.refused("stopfirst", p.restore, 1, d)
        p.state["guests"][0]["status"] = "stopped"
        self.refused("confirm", p.restore, 1, {**d, "confirm": 2})
        self.refused("confirm", p.restore, 1, {**d, "over": "yes"})
        self.confs[1][0]["mp2"] = "tank:e,mp=/z,size=1G"
        self.refused("notinbackup", p.restore, 1, d)
        del self.confs[1][0]["mp2"]
        p.restore(1, d)
        self.assertEqual(flags(self.steps()[0])["force"], "1")
        self.assertEqual(flags(self.steps()[0])["vmid"], "1")

    def test_restore_only_own_backups(self):
        self.refused("nobackup", p.restore, 1, {**self.new(), "vol": VMVOL, "over": False})
        self.refused("nobackup", p.restore, 1, {**self.new(), "vol": "/etc/passwd", "over": False})

    def test_store_off_keeps_list(self):
        g, here = {"id": 1, "type": "lxc"}, {"storage": "pbs", "content": "backup"}
        vol = [{"volid": VOL, "vmid": 1, "subtype": "lxc", "ctime": 5}]
        with tempfile.TemporaryDirectory() as d, mock.patch.object(p, "BACKUPS", Path(d) / "b.json"):
            def reads(disable, fresh=False):
                if fresh:
                    p.backups.update(list=[], read={}, names=None, off=[], bad=[])
                p.backups["when"] = 0
                with mock.patch.object(p, "as_root", lambda m, path, **k: [{**here, "disable": disable}, {"storage": "x", "content": "images"}] if path == "/storage" else vol):
                    p.read_backups()
            reads(1, True)
            self.assertEqual(p.backup_count(g), "off")
            reads(0)
            self.assertEqual((p.backup_count(g), p.backup_count({"id": 9, "type": "lxc"})), ([1, 5], []))
            reads(1, True)     # painel reiniciado com o storage desligado: vale a lista gravada
            self.assertEqual((p.backup_count(g), p.backups["off"], p.backups["bad"]), ([1, 5], ["pbs"], []))
            self.refused("storageoff", p.restore, 1, {**self.new(), "vol": VOL, "over": False})

    def test_backup(self):
        p.backup(1, {"storage": "pbs"})
        f = flags(self.steps()[0])
        self.assertEqual((f["vmid"], f["storage"], f["mode"], f["remove"]), ("1", "pbs", "snapshot", "0"))
        self.calls.clear()
        self.refused("storage", p.backup, 1, {"storage": "tank"})


INSIDE = Path(__file__).with_name("inside.txt").read_text()


class Disks(Base):
    def look(self, disk, gb, text=INSIDE, others=()):
        return p.inside_disk(text, disk, gb * G, others)

    def why(self, r):
        return {v["name"]: v["why"] for v in r["vols"]}

    def test_only_what_is_at_the_end_grows(self):
        self.assertEqual(self.why(self.look("scsi0", 3)), {"sda14": "notlast", "sda15": "notlast", "sda1": None})
        self.assertEqual(self.why(self.look("scsi2", 2)), {"sdc1": "notlast", "sdc2": "swap"})
        r = self.look("scsi3", 2)     # the last one is inside an extended partition, which has to grow first
        self.assertEqual((r["ext"], r["part"], self.why(r)), (2, 5, {"sdd1": "notlast", "sdd5": None}))

    def test_lvm(self):
        r = self.look("scsi1", 4)
        self.assertEqual((r["pv"], r["vg"], r["vgfree"], r["part"], r["tail"]), ("sdb1", "data", 319, 1, 0))
        self.assertEqual(self.why(r), {"data/db": None, "data/old-photos": None, "data/swap0": "swap", "data/web": None})
        self.assertEqual({v["name"]: v["at"] for v in r["vols"]}["data/db"], "/srv/my db")

    def test_disk_without_a_name_is_found_by_size(self):
        self.assertEqual(self.look("virtio1", 3)["dev"], "vda")
        for disk, gb, others in (("virtio1", 3, [3 * G]), ("virtio1", 9, []), ("scsi9", 3, [])):
            with self.assertRaises(LookupError):
                self.look(disk, gb, others=others)

    def test_same_uuid_twice_does_not_grow(self):
        uuid = "09feb4b4-fbc7-4cac-bccb-0d0564e67890"
        self.assertEqual(self.why(self.look("scsi1", 4, INSIDE.replace("e5e9b1ce-6b0f-4ace-989c-cebcf182fc13", uuid)))["data/web"], "fs")

    def test_disk_grown_while_off(self):
        r = self.look("scsi2", 2, INSIDE.replace("sdc 0 4194304", "sdc 0 6291456"))
        self.assertEqual(r["tail"], G + (1 << 20))
        self.assertEqual(self.look("scsi1", 4, INSIDE.replace('"dev_size":"4292870144"', '"dev_size":"5366611968"'))["tail"], G)
        self.assertTrue(self.look("scsi4", 1, INSIDE.replace("1006632960  53207040  953425920       6% /srv/d", "506632960 1 1 6% /srv/d"))["loose"])
        self.assertFalse(self.look("scsi4", 1)["loose"])

    def grow(self, disk, gb, add, share, **k):
        now = {"id": disk, "size": gb * G, "storage": "tank", "free": 100 * G, "why": None, **self.look(disk, gb), **k}
        with mock.patch.object(p, "read_disk", lambda *a: now):
            return p.grow_disk(2, {"disk": disk, "size": gb * G, "add": add, "share": share})

    def test_grow(self):
        self.grow("scsi1", 4, 3, {"data/web": 1024, "data/db": 2048})
        a, b = self.calls[0][0][2]
        self.assertEqual((flags(a)["disk"], flags(a)["size"]), ("scsi1", "+3G"))
        self.assertEqual(b[9:], ["sdb", str(7 * G), "", "1", "sdb1", "/dev/mapper/data-web", "ext4", "/srv/web", "data", "256", "/dev/mapper/data-db", "xfs", "/srv/my db", "data", "512"])
        self.calls.clear()
        self.grow("scsi2", 2, 1, {})     # nothing can take the space: only the disk grows
        self.assertEqual(len(self.calls[0][0][2]), 1)

    def test_grow_refuses(self):
        self.refused("diskshare", self.grow, "scsi1", 4, 1, {"data/web": 9000})
        self.refused("diskchanged", self.grow, "scsi1", 4, 1, {"data/swap0": 10})
        self.refused("diskadd", self.grow, "scsi1", 4, 0, {})
        self.refused("diskadd", self.grow, "scsi1", 4, -1, {})
        self.refused("diskadd", self.grow, "scsi1", 4, 1, {"data/web": -5})
        self.refused("diskspace", self.grow, "scsi1", 4, 101, {})
        self.refused("diskshare", self.grow, "scsi4", 1, 0, {"sde": 1})

    def test_move_and_drop(self):
        conf = {"rootfs": "tank:r,size=8G", "mp0": "/srv/x,mp=/x", "unused0": "tank:old"}
        g = {**p.state["guests"][0], "conf": {"snapshots": 0}}
        two = [{"name": "tank", "free": 99 * G}, {"name": "big", "free": 99 * G}, {"name": "small", "free": G}]
        with mock.patch.object(p, "read_conf", lambda *a: (conf, {})), mock.patch.object(p, "stores", lambda c: two), mock.patch.dict(p.state, guests=[g]), mock.patch.object(p, "is_on", lambda g: False):
            i = g["id"]
            self.refused("nodisk", p.move_disk, i, {"disk": "mp0", "storage": "big"})
            self.refused("storage", p.move_disk, i, {"disk": "rootfs", "storage": "tank"})
            self.refused("diskspace", p.move_disk, i, {"disk": "rootfs", "storage": "small"})
            self.refused("nodisk", p.drop_disk, i, {"disk": "rootfs", "vol": conf["rootfs"]})
            self.refused("nodisk", p.drop_disk, i, {"disk": "unused0", "vol": "tank:other"})
            p.move_disk(i, {"disk": "rootfs", "storage": "big"})
            f = flags(self.calls[0][0][2][0])
            self.assertEqual((f["volume"], f["storage"], "delete" in f), ("rootfs", "big", False))
            self.calls.clear()
            p.drop_disk(i, {"disk": "unused0", "vol": "tank:old"})
            self.assertEqual(flags(self.calls[0][0][2][0])["delete"], "unused0")
            self.calls.clear()
            g["conf"]["snapshots"] = 1
            self.refused("movesnap", p.move_disk, i, {"disk": "rootfs", "storage": "big"})


class Runner(unittest.TestCase):
    """A fake `pvesh`: the task's result decides, not the exit code."""
    def go(self, results, steps=1):
        d = Path(tempfile.mkdtemp())
        (d / "pvesh").write_text(f"""#!{sys.executable}
import json, sys
from pathlib import Path
f, results = Path({str(d / 'n')!r}), {results!r}
n = int(f.read_text()) if f.exists() else 0
if sys.argv[1] == "get":
    print(json.dumps({{"exitstatus": results[n - 1]}}))
else:
    f.write_text(str(n + 1))
    if results[n] == "refused":
        print("400 no"); sys.exit(2)
    print('"UPID:demo:1:2:3:x:1:root@pam:"')
""")
        (d / "pvesh").chmod(0o755)
        code = p.RUNNER.replace("time.sleep(5)", "pass")
        r = subprocess.run([sys.executable, "-I", "-c", code, json.dumps([["pvesh", "create"]] * steps)], env={"PATH": str(d)}, capture_output=True, text=True)
        return r.returncode, r.stdout.strip(), int((d / "n").read_text())

    def test_results(self):
        self.assertEqual(self.go(["OK", "WARNINGS: 1"], 2), (0, "", 2))
        self.assertEqual(self.go(["command failed", "OK"], 2), (1, "command failed", 1))   # the next step doesn't run
        self.assertEqual(self.go(["refused", "OK"], 2), (1, "400 no", 1))
        self.assertEqual(self.go(["can't lock file 'x' - got timeout", "OK"]), (0, "", 2))


class Snapshots(Base):
    def test_actions(self):
        p.snapshot(1, {"action": "create", "name": "before", "text": "x\ny"})
        self.assertEqual(flags(self.calls[0][0][2][0]), {"snapname": "before", "description": "x\ny"})
        p.snapshot(2, {"action": "create", "name": "ram", "ram": True})
        self.assertEqual(flags(self.calls[1][0][2][0])["vmstate"], "1")
        p.snapshot(1, {"action": "rollback", "name": "before"})
        self.assertEqual(flags(self.calls[2][0][2][0]), {"start": "1"})
        p.snapshot(3, {"action": "delete", "name": "before"})
        self.assertEqual(self.calls[3][0][2][0][1], "delete")

    def test_refusals(self):
        for n in ("", "1a", "a/b", "current", "pending", "vzdump", "a" * 41, None):
            self.refused("snapname", p.snapshot, 1, {"action": "create", "name": n})
        self.refused("action", p.snapshot, 1, {"action": "x", "name": "abc"})

    def test_count(self):
        self.assertEqual(p.count_snapshots("a: 1\n[PENDING]\nx: 1\n[pve:pending]\n[special:cloudinit]\n[one]\n[two-b]\n"), 2)


class HostFolders(Base):
    """A fake `pvesh` with one container: Proxmox refuses a snapshot while a folder from the host is mounted."""
    MPS = {"mp0": "/srv/a,mp=/a", "mp1": "/srv/b,mp=/b,ro=1"}

    def go(self, on=True, fail="", steps=("snapshot",), saved=None, extra=None):
        d = Path(tempfile.mkdtemp())
        st, keep = d / "st", d / "1.json"
        st.write_text(json.dumps({"on": on, "conf": {"rootfs": "tank:x", "mp2": "tank:y,mp=/y", **(self.MPS if extra is None else extra)}, "log": []}))
        if saved:
            keep.write_text(json.dumps(saved))
        (d / "pvesh").write_text(f"""#!{sys.executable}
import json, sys
from pathlib import Path
st = Path({str(st)!r}); s = json.loads(st.read_text()); a = sys.argv; act = a[2].rsplit("/", 1)[1]; conf = s["conf"]
def out(x=None):
    st.write_text(json.dumps(s)); print(json.dumps(x)); sys.exit(0)
if a[1] == "get":
    out(conf if act == "config" else {{"status": "running" if s["on"] else "stopped"}})
word = act + ("-del" if "--delete" in a else "")
s["log"].append(word)
if word == {fail!r}:
    st.write_text(json.dumps(s)); print("400 no"); sys.exit(2)
if act == "config":
    assert not s["on"]
    o = dict(zip(a[3::2], a[4::2]))
    for k in o.pop("--delete", "").split(","): conf.pop(k, None)
    conf.update({{k[2:]: v for k, v in o.items()}})
elif act == "shutdown": s["on"] = False
elif act == "start": s["on"] = True
elif act in ("snapshot", "rollback"):
    assert not s["on"] and not any(v.startswith("/") for v in conf.values())
    assert Path({str(keep)!r}).exists()
out()
""")
        (d / "pvesh").chmod(0o755)
        r = subprocess.run([sys.executable, "-I", "-c", p.RUNNER.replace("time.sleep(5)", "pass"), json.dumps([["pvesh", "create", "/nodes/n/lxc/1/" + x] for x in steps]),
                            json.dumps({"path": "/nodes/n/lxc/1", "file": str(keep)})], env={"PATH": str(d)}, capture_output=True, text=True)
        s = json.loads(st.read_text())
        self.assertEqual(r.stderr, "")
        return r, s, {k: v for k, v in s["conf"].items() if v.startswith("/")}, keep.exists()

    def test_on(self):
        r, s, mps, kept = self.go()
        self.assertEqual((r.returncode, s["on"], mps, kept), (0, True, self.MPS, False))
        self.assertEqual(s["log"], ["shutdown", "config-del", "snapshot", "config", "start"])

    def test_off(self):
        r, s, mps, kept = self.go(on=False)
        self.assertEqual((r.returncode, s["on"], mps, kept), (0, False, self.MPS, False))

    def test_failed_snapshot_puts_everything_back(self):
        r, s, mps, kept = self.go(fail="snapshot")
        self.assertEqual((r.returncode, s["on"], mps, kept), (1, True, self.MPS, False))
        self.assertIn("400 no", r.stdout)

    def test_failed_shutdown_changes_nothing(self):
        r, s, mps, kept = self.go(fail="shutdown")
        self.assertEqual((r.returncode, s["on"], mps, kept, s["log"]), (1, True, self.MPS, False, ["shutdown"]))

    def test_never_starts_without_the_folders(self):
        r, s, mps, kept = self.go(fail="config")
        self.assertEqual((r.returncode, s["on"], mps, kept), (1, False, {}, True))
        self.assertIn("@folders", r.stdout)

    def test_resumes(self):   # the host went down halfway: no folders in the configuration, and the container came up on its own
        r, s, mps, kept = self.go(steps=(), extra={}, saved={"on": True, "mps": self.MPS})
        self.assertEqual((r.returncode, s["on"], mps, kept), (0, True, self.MPS, False))
        r, s, mps, kept = self.go(on=False, steps=(), extra={"mp0": "tank:z,mp=/z"}, saved={"on": False, "mps": self.MPS})   # its place was taken
        self.assertEqual((r.returncode, s["on"], sorted(mps.values()), s["conf"]["mp0"]), (0, False, sorted(self.MPS.values()), "tank:z,mp=/z"))

    def test_request(self):
        self.confs[1] = ({"rootfs": "tank:x", **self.MPS}, {})
        with mock.patch.object(p, "FOLDERS", Path(tempfile.mkdtemp())), mock.patch.object(p, "pve", lambda *a: [{"name": "current"}, {"name": "before"}]):
            self.refused("snapused", p.snapshot, 1, {"action": "create", "name": "before"})   # nothing is shut down
            self.refused("snapgone", p.snapshot, 1, {"action": "rollback", "name": "other"})
            p.snapshot(1, {"action": "rollback", "name": "before"})
            p.snapshot(1, {"action": "delete", "name": "before"})
        self.assertEqual(flags(self.calls[0][0][2][0]), {})   # it only starts after the folders are back
        self.assertTrue(self.calls[0][1]["folders"]["file"].endswith("/1.json"))
        self.assertEqual(self.calls[1][1], {})
        for kind, ok in (("zfspool", True), ("dir", False)):
            with mock.patch.object(p, "pve", lambda *a: [{"storage": "tank", "type": kind}]):
                self.assertIs(p.can_snapshot(p.state["guests"][0]), ok)


class Text(unittest.TestCase):
    def test_accents(self):
        self.assertEqual([p.fix_text(x) for x in ("at\u00c3\u00a9", "at\u00e9", "ok", "\u2713")], ["at\u00e9", "at\u00e9", "ok", "\u2713"])


class Notes(Base):
    def test_saves_and_clears(self):
        with mock.patch.object(p, "pve", lambda *a: {"digest": "d"}):
            p.set_notes(1, {"text": "á\nb", "digest": "d"})
            p.set_notes(1, {"text": "  ", "digest": "d"})
        self.assertEqual([c[1] for c in self.calls], [{"digest": "d", "description": "á\nb"}, {"digest": "d", "delete": "description"}])

    def test_refusals(self):
        self.refused("notes", p.set_notes, 1, {"text": "x" * 8193, "digest": "d"})
        self.refused("notes", p.set_notes, 1, {"text": 1, "digest": "d"})
        self.refused("invalid", p.set_notes, 1, {"text": "x"})


class Read(Base):
    def test_details(self):
        self.confs[1] = ({"memory": "512", "swap": "256", "net0": CT, "rootfs": "tank:subvol-1-disk-0,size=8G", "mp0": "/srv/x,mp=/x,ro=1",
                          "mp1": "tank:d,mp=/y,size=1T"}, {})
        d = p.details("lxc", 1, True)
        self.assertEqual(d["ram"], {"memory": 512, "swap": 256, "next": None})
        self.assertEqual(d["nets"], [{"id": "net0", "raw": CT, "name": "eth0", "bridge": "vmbr0", "vlan": None, "firewall": True, "ip": "10.0.0.5/24", "gw": "10.0.0.1", "later": False}])
        self.assertEqual(d["disks"], [{"id": "rootfs", "at": "/", "storage": "tank", "vol": "tank:subvol-1-disk-0", "size": 8 * G}, {"id": "mp0", "at": "/x", "path": "/srv/x", "size": 0},
                                      {"id": "mp1", "at": "/y", "storage": "tank", "vol": "tank:d", "size": 1024 * G}])

    def test_vm(self):
        self.confs[2] = ({"memory": "4096", "net0": VM, "scsi0": "lvm:vm-2-disk-0,size=32G", "ide2": "none,media=cdrom", "scsihw": "virtio-scsi-single",
                          "efidisk0": "lvm:vm-2-disk-1,size=4M"}, {"memory": "8192"})
        d = p.details("qemu", 2, True)
        self.assertEqual(d["ram"], {"memory": 4096, "swap": None, "next": 8192})
        self.assertEqual([x["id"] for x in d["disks"]], ["scsi0"])
        self.assertEqual(d["nets"][0]["name"], "net0")
        self.assertIsNone(p.details("qemu", 2, False)["ram"]["next"])
        self.assertEqual(p.details("qemu", 2, False)["ram"]["memory"], 8192)

    def test_config_is_parsed_again_only_when_it_changes(self):
        text = ["memory: 512\n"]
        with mock.patch.object(p, "cards", {}), mock.patch.object(p.Path, "read_text", lambda *a: text[0]), mock.patch.object(p, "details", side_effect=lambda *a: text[0]) as d:
            for t, on, want in (("memory: 512\n", True, 1), ("memory: 512\n", True, 1), ("memory: 1024\n", True, 2), ("memory: 1024\n", False, 3), ("memory: 1024\n", False, 3)):
                text[0] = t
                self.assertEqual(p.card_conf("lxc", 1, on)[1], t)
                self.assertEqual(d.call_count, want)

    def test_agent_is_asked_once_for_swap_and_containers(self):
        self.confs[2] = ({"ostype": "l26", "agent": "enabled=1"}, {})
        out = "SwapTotal:  2048 kB\nSwapFree:  1024 kB\nDOCKER\nD|web|running|Up 2 hours|app|x|web|\nD|old|exited|Exited (0) 2 hours ago|app|x|old|\n"
        done = lambda *a, **k: subprocess.CompletedProcess(a, 0, out, "")
        for n in ("agent_next", "boxes", "vm_swap", "synced", "inner"):
            m = mock.patch.object(p, n, {})
            m.start()
            self.addCleanup(m.stop)
        with mock.patch.object(p, "vm_exec", side_effect=done) as e, mock.patch.object(p, "keep_synced") as k:
            p.agent_inside(2)
            p.agent_inside(2)
            self.assertEqual((e.call_count, k.call_count), (1, 1))
        self.assertEqual((p.vm_swap[2], [i["name"] for i in p.boxes[2]]), ((1 << 20, 2 << 20), ["web"]))
        self.assertEqual([(i["name"], i["on"], i["group"]) for i in p.inner[2]["items"]], [("web", True, "app"), ("old", False, "app")])
        self.assertGreater(p.agent_next[2] - p.time.monotonic(), 290)
        out += "PACING\n"      # the containers are still coming up one at a time
        with mock.patch.object(p, "vm_exec", side_effect=done), mock.patch.object(p, "keep_synced"), mock.patch.object(p, "is_vm", lambda v: True):
            p.inspect(2)        # after an action it doesn't wait for the next turn
        self.assertLess(p.agent_next[2] - p.time.monotonic(), 31)
        p.agent_next.clear()
        with mock.patch.object(p, "vm_exec", lambda *a, **k: subprocess.CompletedProcess(a, 255, "", "not running")):
            p.agent_inside(2)
        self.assertEqual((p.vm_swap, p.boxes), ({}, {}))
        self.assertEqual((len(p.inner[2]["items"]), p.inner[2]["error"]), (2, {"error": "innertimeout"}))   # keeps the last list
        self.assertLess(p.agent_next[2] - p.time.monotonic(), 61)      # asks again soon: it may be starting
        self.confs[2] = ({"ostype": "win11", "agent": "1"}, {})
        p.agent_next.clear()
        with mock.patch.object(p, "vm_exec") as e:
            p.agent_inside(2)
            e.assert_not_called()

    def test_network_monitoring_switch(self):
        with mock.patch.object(p, "watch", {"net": True, "cpu": True}), tempfile.TemporaryDirectory() as d, mock.patch.object(p, "WATCH_FILE", Path(d, "m.json")):
            self.assertEqual(p.save_watch({"cpu": [108], "net": False}), {"net": False, "cpu": True})   # file from the version that had the CPU of each guest
            self.assertEqual(json.loads(p.WATCH_FILE.read_text()), {"net": False, "cpu": True})
            self.assertEqual(p.save_watch({"cpu": False}), {"net": False, "cpu": False})   # one at a time: the other stays as it was
            self.assertEqual(p.save_watch({"net": True}), {"net": True, "cpu": False})
            self.assertEqual(p.clean_watch({"net": False}), {"net": False, "cpu": True})   # a file from before the CPU chart
            for bad in ({}, [], {"net": 1}, {"cpu": 108, "on": True}, {"net": True, "cpu": None}, {"cpu": [1]}):
                self.refused("invalid", p.save_watch, bad)

    def test_default_memory(self):
        self.assertEqual(p.details("lxc", 1, True)["ram"], {"memory": 512, "swap": 512, "next": None})

    def test_note_preview(self):
        self.assertEqual(p.first_notes("#%23 T%C3%ADtulo\n#\n#<b>x</b> **y**\narch: amd64\n[snap]\n#z\n"), "Título x y")


class HostCpu(unittest.TestCase):
    def test_share(self):
        self.assertAlmostEqual(p.cpu_share((1000, 800), (1200, 950)), .25)
        self.assertEqual(p.cpu_share((1000, 800), (1200, 1000)), 0)
        self.assertIsNone(p.cpu_share((1000, 800), (1000, 800)))

    def test_ticks(self):   # guest (o 9º campo) já está em user: não pode contar duas vezes
        with mock.patch.object(p.Path, "read_text", lambda self: "cpu  100 1 20 800 5 0 2 0 90 0\ncpu0 1 2 3\n"):
            self.assertEqual(p.cpu_ticks(), (928, 805))


class Viewing(unittest.TestCase):
    def setUp(self):
        p.wake.clear()
        p.fresh.set()
        p.missing.clear()
        self.addCleanup(p.missing.clear)
        self.addCleanup(p.wake.clear)

    def test_open_page_does_not_ask_again(self):
        p.viewed = p.time.monotonic() - 4
        p.view()
        self.assertTrue(p.watching())
        self.assertFalse(p.wake.is_set())

    def test_closed_page_stops_and_opening_reads(self):
        p.viewed = p.time.monotonic() - 1000
        self.assertFalse(p.watching())
        p.missing[(101, "docker", "x")] = 5000.0
        with mock.patch.object(p, "fresh") as fresh:
            p.view()
        fresh.clear.assert_called_once()
        fresh.wait.assert_called_once()
        self.assertTrue(p.watching())
        self.assertTrue(p.wake.is_set())
        self.assertAlmostEqual(p.missing[(101, "docker", "x")], 6000, delta=2)


class Prefs(unittest.TestCase):
    PREFS = {"theme": "neon", "language": "en-US", "collapsed": [108], "login": None}

    def test_sections(self):
        p.save_prefs("a@pve", {**self.PREFS, "sections": ["s-0a1b2c/stack", "108/more", "108/more", "108/loose"]})
        self.assertEqual(p.read_prefs()["a@pve"]["sections"], ["108/loose", "108/more", "s-0a1b2c/stack"])
        p.save_prefs("a@pve", self.PREFS)   # a page still open from before the sections existed keeps what was saved
        self.assertEqual(p.read_prefs()["a@pve"]["sections"], ["108/loose", "108/more", "s-0a1b2c/stack"])

    def test_refusals(self):
        for bad in (["108/other"], ["../more"], [1], "108/more"):
            with self.assertRaises(p.Refuse):
                p.save_prefs("b@pve", {**self.PREFS, "sections": bad})


KEY = "ssh-ed25519 " + p.base64.b64encode(b"k" * 51).decode()


class Consoles(Base):
    def setUp(self):
        super().setUp()
        p.consoles, p.servers = {}, {}
        for n, v in {"scan_key": lambda s: KEY, "ssh_run": lambda *a: None, "close_ssh": lambda s: None, "public_key": lambda: ""}.items():
            m = mock.patch.object(p, n, v)
            m.start()
            self.addCleanup(m.stop)

    def add(self, i=1, **k):
        d = {"id": i, "host": "10.0.0.9", "port": 22, "user": "ana", "auth": "key", **k}
        self.assertIn("confirm", p.console_action("/api/console", d)) if not p.consoles.get(i) else None
        return p.console_action("/api/console", {**d, "fingerprint": p.fingerprint(KEY)})["cid"]

    def test_container_opens_from_the_host_with_nothing_set_up(self):
        cmd, how = p.console_open(1, "", True)
        self.assertEqual((cmd[:3], how), (["lxc-attach", "-n", "1"], p.DIRECT))
        self.refused("noserver", p.console_open, 1, "", False)   # without the permission in Proxmox
        self.refused("noserver", p.console_open, 2, "", True)    # a VM needs SSH
        self.refused("noserver", p.console_open, 99, "", True)
        self.assertFalse(p.console_info(0, True)["ready"])

    def test_ssh_switch(self):
        cid = self.add()
        self.assertEqual(p.console_open(1, "", True)[1], "ssh=ana@10.0.0.9:22")   # the only one
        self.assertNotIn("key", p.console_info(1, True)["ssh"][0])
        p.console_action("/api/console/ssh", {"id": 1, "on": False})
        self.assertEqual(p.console_open(1, cid, True)[1], p.DIRECT)
        self.assertFalse(p.console_info(1, False)["ready"])
        self.assertEqual(p.consoles[1]["ssh"][0]["cid"], cid)    # still saved
        self.add(cid=cid, user="bia")                            # editing doesn't turn it on
        self.assertEqual((p.consoles[1]["on"], [c["user"] for c in p.consoles[1]["ssh"]]), (False, ["bia"]))
        self.refused("noserver", p.console_action, "/api/console/ssh", {"id": 2, "on": True})

    def test_two_connections(self):
        a, b = self.add(2), self.add(2, user="bia")
        self.refused("conpick", p.console_open, 2, "", True)
        self.refused("noserver", p.console_open, 2, "00000000", True)
        self.assertEqual(p.console_open(2, b, False)[1], "ssh=bia@10.0.0.9:22")
        p.console_action("/api/console/apagar", {"id": 2, "cid": b})
        self.assertEqual(p.console_open(2, "", False)[1], "ssh=ana@10.0.0.9:22")
        p.console_action("/api/console/apagar", {"id": 2, "cid": a})
        self.assertEqual((p.consoles, json.loads(p.CONSOLES_FILE.read_text())), ({}, []))
        self.refused("noserver", p.console_action, "/api/console/apagar", {"id": 2, "cid": a})

    def test_old_file_keeps_using_ssh(self):
        x = p.clean_access({"id": 1, "host": "", "port": 22, "user": "root", "auth": "key", "key": KEY})
        self.assertEqual((x["on"], len(x["ssh"])), (True, 1))
        self.assertEqual(p.clean_access(json.loads(json.dumps(x))), x)
        for bad in ({**x, "on": 1}, {**x, "ssh": []}, {**x, "id": -1}, {**x, "ssh": x["ssh"] * 2}, {**x, "ssh": [{**x["ssh"][0], "cid": "../x"}]}, {**x, "ssh": [{**x["ssh"][0], "host": "-oX"}]}):
            self.refused("setfile", p.clean_access, bad)

    def test_login_shell(self):
        with tempfile.TemporaryDirectory() as d:
            for line, shell in (("root:x:0:0:root:%s:/bin/sh" % d, "/bin/sh"), ("root:x:0:0::%s:/usr/sbin/nologin" % d, "/bin/sh"), ("root:x:0:0::%s:/not/here" % d, "/bin/sh")):
                Path(d, "passwd").write_text("bin:x:1:1::/bin:/bin/false\n" + line + "\n")
                r = subprocess.run(["sh", "-c", p.LOGIN.replace("/etc/passwd", d + "/passwd")], input='echo "$SHELL $HOME $USER"; pwd -P', capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
                self.assertEqual(r.stdout.split("\n")[:2], [f"{shell} {d} root", os.path.realpath(d)], r.stderr)


class Pace(Base):
    """Profiles: how long to wait between one container and the next."""
    def setUp(self):
        super().setUp()
        self.ran, self.fail = [], None

        def pct(v, *cmd, timeout=20):
            self.ran.append((v, *cmd))
            return subprocess.CompletedProcess(cmd, 1 if self.fail and self.fail in cmd else 0, "", "boom" if self.fail and self.fail in cmd else "")
        item = lambda n, svc, deps=(), on=True: {"kind": "docker", "name": n, "on": on, "group": "app", "svc": svc, "deps": list(deps)}
        items = [item("api", "api", ["db"]), item("db", "db"), item("web", "web", ["api"]), item("old", "old", on=False)]
        self.slept = []
        for n, v in {"pct": pct, "inspect": lambda v: p.inner.__setitem__(v, {"items": items, "error": None}), "inner": {}, "pace": p.NO_PACE, "synced": {}, "slow": {}, "slow_errors": {},
                     "guest_action": lambda v, a: self.ran.append((v, a))}.items():
            m = mock.patch.object(p, n, v)
            m.start()
            self.addCleanup(m.stop)
        m = mock.patch.object(p.time, "sleep", self.slept.append)
        m.start()
        self.addCleanup(m.stop)

    def set(self, *l, on=True, off=(), default=None):
        with mock.patch.object(p.threading, "Thread"):
            p.save_pace({"on": on, "off": list(off), "default": default or {}, "profiles": [{"vmid": v, "name": n, "up": u, "down": d} for v, n, u, d in l]})
        return {x["name"]: x["id"] for x in p.pace["profiles"]}

    def test_own_profile_wins_over_global(self):
        self.assertIsNone(p.usual(1))
        self.set((0, "ten", 10, 10), (0, "g15", 15, 15), (1, "own", 5, 7))
        self.assertEqual([x["name"] for x in p.paces(1)], ["own"])
        self.assertEqual((p.gap_of(1, "up"), p.gap_of(1, "down"), p.gap_of(3, "up")), (5, 7, 10))
        self.assertEqual(p.gaps(), "* 10 10\n1 5 7\n")

    def test_default_and_only_one(self):
        ids = self.set((0, "ten", 10, 10), (0, "g15", 15, 20))
        p.pace = p.clean_pace({**p.pace, "default": {"0": ids["g15"]}})
        self.assertEqual(p.gap_of(3, "down"), 20)
        self.set((0, "one", 3, 4))
        self.assertEqual(p.usual(3)["name"], "one")

    def test_saved_profiles_load_at_startup(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "ajustes").mkdir()
            Path(d, "ajustes/ritmos.json").write_text(json.dumps({**p.NO_PACE, "profiles": [{"id": "p-00000001", "vmid": 108, "name": "a", "up": 1, "down": 2}]}))
            code = f"import runpy; print(runpy.run_path({p.__file__!r})['gap_of'](108, 'down'))"
            r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env={**os.environ, "DATA_DIR": d})
            self.assertEqual(r.stdout.strip(), "2", r.stderr)

    def test_switched_off(self):
        self.set((0, "ten", 10, 10), off=[1])
        self.assertEqual((p.paces(1), p.gap_of(3, "up")), ([], 10))
        self.assertEqual(p.gaps(), "* 10 10\n1 0 0\n")
        self.set((0, "ten", 10, 10), (1, "own", 5, 5), on=False)
        self.assertEqual((p.usual(1), p.usual(3)), (None, None))
        self.assertEqual(p.gaps(), "* 0 0\n1 0 0\n")

    def test_bad_values(self):
        ok = {"vmid": 0, "name": "a", "up": 1, "down": 1}
        for x in ({**ok, "name": " "}, {**ok, "up": -1}, {**ok, "up": 601}, {**ok, "down": 1.5}, {**ok, "down": True}, {**ok, "vmid": -1}, {**ok, "id": "../x"}, "x"):
            self.refused("pace", p.clean_pace, {**p.NO_PACE, "profiles": [x]})
        self.refused("setfile", p.clean_pace, {"on": 1}, "setfile")

    def slowly(self, *a, cancel=False):
        with mock.patch.object(p.threading, "Thread") as th:
            p.slow_stop(*a)
        if cancel:
            p.slow[1]["cancel"].set()
        waits = []
        real = p.slow[1]["cancel"]
        p.slow[1]["cancel"] = mock.Mock(wait=lambda s: waits.append(s) or real.is_set(), is_set=real.is_set)
        th.call_args.kwargs["target"]()
        return waits

    def test_slow_stop(self):
        i = self.set((0, "g", 2, 9))["g"]
        self.assertEqual(self.slowly(1, "shutdown", i), [9, 9])
        self.assertEqual([x[3] for x in self.ran if x[1:3] == ("docker", "stop")], ["web", "api", "db"])
        self.assertEqual(self.ran[-1], (1, "shutdown"))
        self.assertIn("keep", self.ran[1][3])      # the list is saved before anything stops
        self.assertEqual((p.slow, json.loads(p.SLOW_FILE.read_text())), ({}, {}))

    def test_slow_stop_in_a_vm(self):
        """Same thing through the QEMU agent: the containers first, in order, and then the VM."""
        i = self.set((0, "g", 2, 9))["g"]
        ps = "D|web|running|Up 2 hours|app|x|web|api:service_started:false\nD|api|running|Up 2 hours|app|x|api|\nD|old|exited|Exited (0) 2 hours ago|app|x|old|\n"

        def vm(v, *cmd, timeout=20):
            self.ran.append((v, *cmd))
            return subprocess.CompletedProcess(cmd, 0, ps if cmd[-1] == p.DOCKER_PS else "", "")
        with mock.patch.object(p, "vm_exec", vm), mock.patch.object(p.threading, "Thread") as th:
            p.slow_stop(2, "shutdown", i)
            self.assertEqual(p.slow_info(2)["total"], 2)
            p.slow[2]["cancel"] = mock.Mock(wait=lambda s: False, is_set=lambda: False)
            th.call_args.kwargs["target"]()
        self.assertEqual([x[3] for x in self.ran if x[1:3] == ("docker", "stop")], ["web", "api"])
        self.assertEqual(self.ran[-1], (2, "shutdown"))
        g = next(g for g in p.state["guests"] if g["id"] == 2)
        with mock.patch.dict(g, paused="paused"):
            self.refused("stopped", p.slow_stop, 2, "shutdown", i)

    def test_command_in_a_vm(self):
        out = lambda s, e="": mock.patch.object(p.subprocess, "run", return_value=mock.Mock(stdout=s, stderr=e))
        with out('{"exitcode":3,"exited":1,"out-data":"a\\n","err-data":"b"}') as m:
            r = p.run(2, "sh", "-c", "x", timeout=300)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (3, "a\n", "b"))
        self.assertEqual(m.call_args[0][0], ["qm", "guest", "exec", "2", "--timeout", "300", "--", "sh", "-c", "x"])
        with out("", "QEMU guest agent is not running\n"):
            self.assertEqual(p.vm_exec(2, "x").returncode, 255)
            self.refused("inner", p.vm_boxes, 2)
        with out('timeout reached, returning pid\n{"pid":7}'), self.assertRaises(subprocess.TimeoutExpired):
            p.vm_exec(2, "x")

    def test_slow_stop_failure_brings_everything_back(self):
        i, self.fail = self.set((0, "g", 2, 9))["g"], "db"
        self.slowly(1, "shutdown", i)
        self.assertEqual([x[3] for x in self.ran if x[1:3] == ("docker", "start")], ["api", "web"])
        self.assertEqual(self.slept, [0, 2])
        self.assertNotIn((1, "shutdown"), self.ran)
        self.assertIn("error", p.slow_info(1))

    def test_slow_stop_cancelled(self):
        self.slowly(1, "reboot", self.set((0, "g", 2, 9))["g"], cancel=True)
        self.assertNotIn((1, "reboot"), self.ran)
        self.assertEqual(p.slow, {})

    def test_slow_stop_refused(self):
        ids = self.set((0, "g", 2, 9), (1, "own", 1, 1))
        m = mock.patch.object(p, "vm_exec", lambda *a, **k: subprocess.CompletedProcess(a, 255, "", "QEMU guest agent is not running"))
        m.start()
        self.addCleanup(m.stop)
        for code, *a in (("pace", 1, "shutdown", ids["g"]), ("inner", 2, "shutdown", ids["g"]), ("stopped", 3, "shutdown", ids["g"]), ("action", 1, "stop", ids["own"])):
            self.refused(code, p.slow_stop, *a)
        self.fail = "sh"
        self.refused("pacein", p.slow_stop, 1, "shutdown", ids["own"])
        self.assertEqual((p.slow, [x for x in self.ran if "stop" in x]), ({}, []))

    def test_guest_script(self):
        """The real script with a fake Docker: order, boot, and nothing lost when a container doesn't start."""
        with tempfile.TemporaryDirectory() as d:
            D = Path(d)
            (D / "docker").write_text("""#!/bin/sh
cd %s; case $1 in info) ;; ps) cat run;; stop) shift; for c; do echo "stop $c" >> log; grep -vx "$c" run > r2; mv r2 run; done;; start) echo "start $2" >> log; [ "$2" != "$(cat broken)" ] && echo $2 >> run;;
update) p=${2#*=}; shift 2; echo "$p $*" >> pol; for c; do sed "s/^[a-z-]* $c$/$p $c/" policy > p2; mv p2 policy; done;;
inspect) f=$3; shift 3; case "$f" in *Policy*) for c; do grep " $c$" policy; done;; *Running*) grep -qx "$1" run && echo true || echo false;; '{{.Name}}') echo /$1;; *) for c; do grep "^$c|" all; done;; esac;; esac
""" % d)
            (D / "systemctl").write_text("#!/bin/sh\necho stopping\n")
            (D / "sleep").write_text(f"#!/bin/sh\necho sleep $1 >> {d}/log\n")
            for x in ("docker", "systemctl", "sleep"):
                (D / x).chmod(0o755)
            (D / "all").write_text("w|/web|app|web|api:service_started:false\na|/api|app|api|db:service_healthy:true,cache:x:y\nd|/db|app|db|\nz|/alone|||\n")
            (D / "run").write_text("w\na\nd\nz\n")
            (D / "broken").write_text("")
            (D / "policy").write_text("always w\nunless-stopped a\nalways d\nno z\n")
            (D / "neon-pace").write_text(p.GUEST_PACE.replace("/var/lib/neon-pace", d + "/st"))
            (D / "st").mkdir()
            (D / "st/up").write_text("15\n")
            (D / "st/down").write_text("8\n")

            def go(*a):
                (D / "log").write_text("")
                r = subprocess.run(["sh", d + "/neon-pace", *a], capture_output=True, text=True, env={"PATH": d + ":/usr/bin:/bin"})
                return r.stdout.split(), (D / "log").read_text().splitlines()
            self.assertEqual(go("order", "w", "a", "gone", "d", "z")[0], ["z", "d", "a", "w"])
            self.assertEqual(go("boot")[1], [])           # nothing was noted: nothing to do
            self.assertEqual(sorted(go("bye")[1]), ["stop a", "stop d", "stop w", "stop z"])
            self.assertEqual((D / "policy").read_text(), "unless-stopped w\nunless-stopped a\nunless-stopped d\nno z\n")   # or Docker would start them by itself
            self.assertEqual(go("boot")[1], ["start z", "sleep 15", "start d", "sleep 15", "start a", "sleep 15", "start w"])
            self.assertFalse((D / "st/list").exists() or (D / "st/always").exists())
            self.assertEqual((D / "policy").read_text(), "always w\nunless-stopped a\nalways d\nno z\n")
            self.assertEqual(go("stop")[1], ["stop w", "sleep 8", "stop a", "sleep 8", "stop d", "sleep 8", "stop z"])
            go("bye")                                     # the shutdown after it keeps the list
            self.assertEqual(sorted((D / "st/always").read_text().split()), ["d", "w"])
            (D / "broken").write_text("d")
            self.assertEqual(go("boot")[1][-2:], ["sleep 15", "start d"])
            self.assertEqual(sorted((D / "run").read_text().split()), ["a", "w", "z"])
            (D / "st/list").write_text("d\n")            # a boot was still under way: "stop" keeps what was pending
            (D / "broken").write_text("")
            go("stop")
            self.assertEqual(sorted((D / "st/list").read_text().split()), ["a", "d", "w", "z"])
            self.assertTrue((D / "st/stopping").exists())
            go("forget")
            self.assertEqual((D / "policy").read_text(), "always w\nunless-stopped a\nalways d\nno z\n")

    def test_scripts_can_ask(self):
        import socket
        self.set((0, "ten", 10, 12), (1, "own", 5, 7))
        with tempfile.TemporaryDirectory() as d, mock.patch.object(p, "PACE_SOCK", d + "/s"):
            with mock.patch.object(p.threading, "Thread", REAL_THREAD):
                p.serve_pace()
            self.assertEqual(os.stat(d + "/s").st_mode & 0o777, 0o600)
            for path, want in (("/pausa", b"* 10 12\n1 5 7\n"), ("/neon-pace", p.GUEST_PACE.encode()), ("/x", b"")):
                with socket.socket(socket.AF_UNIX) as c:
                    c.connect(d + "/s")
                    c.sendall(f"GET {path} HTTP/1.0\r\n\r\n".encode())
                    got = b""
                    while b := c.recv(65536):
                        got += b
                self.assertEqual(got.partition(b"\r\n\r\n")[2], want)

    def test_host_restart(self):
        ran, on = [], set()

        def run(cmd, **k):
            ran.append(cmd)
            return subprocess.CompletedProcess(cmd, 0 if cmd[1] != "is-active" or cmd[-1].rsplit(".")[-1] in on else 3, "", "")
        with mock.patch.object(p.subprocess, "run", run), mock.patch.object(p.subprocess, "Popen", lambda c, **k: ran.append(c)), mock.patch.object(p, "as_root", lambda *a, **k: ran.append("direct")):
            p.restart_host("ana", None)
            self.assertEqual(ran[-1], "direct")
            p.restart_host("ana", None, True)
            self.assertIn("--no-block", ran[-1])
            self.assertNotIn("$", ran[-1][-3].replace("$$", ""))     # systemd-run would expand a single one
            on.add("service")
            self.assertTrue(p.planned_restart()["closing"])
            p.cancel_restart()
            self.assertEqual(ran[-1][-1], "resume")
            on.clear()
            at = int(p.time.time()) + 600
            p.restart_host("ana", at, True)
            self.assertIn(f"--on-calendar=@{at}", ran[-1])
            on.add("timer")
            self.assertNotIn("closing", p.planned_restart())
            self.refused("invalid", p.restart_host, "ana", at, "yes")
            self.refused("when", p.restart_host, "ana", 5, True)


class Processes(unittest.TestCase):
    LINUX = ("L|100|4096\n500.00 900.00\n"
             "7 (a) b (c)) S 1 7 7 0 -1 0 0 0 0 0 150 50 0 0 20 0 3 0 1000 9999 25 0\n"
             "9 (kworker/0:1) I 2 0 0 0 -1 0 0 0 0 0 5 5 0 0 20 0 1 0 10 0 0 0\n"
             "==\n      7 www-data   /usr/sbin/nginx -g daemon off;\n      9 root   [kworker/0:1]\n")

    def test_linux_listing(self):
        clock, tick, rows = p.text_procs(self.LINUX)
        self.assertEqual((clock, tick, len(rows)), (500.0, 100, 1))     # kernel tasks stay out
        r = rows[0]
        self.assertEqual((r["comm"], r["ticks"], r["threads"], r["rss"], r["user"], r["cmd"]), ("a) b (c)", 200, 3, 25 * 4096, "www-data", "/usr/sbin/nginx -g daemon off;"))

    def test_bsd_and_mac_listing(self):
        text = ("B|100|4096\n   11     0 root 593.0 96 RNL 07:52:01 46:45:57.00 [idle]\n  345     1 _www 1,5 2048 Ss 2-01:00:00 1:02.50 /Applications/My App.app/Contents/MacOS/My App --x\n"
                "==\n   11 idle\n  345 /Applications/My App.app/Contents/MacOS/My App\n")
        _, tick, rows = p.text_procs(text)
        self.assertEqual((tick, len(rows)), (0, 1))
        self.assertEqual((rows[0]["name"], rows[0]["cpu"], rows[0]["rss"], rows[0]["age"], rows[0]["time"]), ("My App", 1.5, 2048 * 1024, 176400, 62.5))

    def test_cpu_between_two_readings(self):
        rows = [{"pid": 1, "start": 0, "ticks": 300}, {"pid": 2, "start": 49950, "ticks": 20}, {"pid": 3, "start": 0, "ticks": 900}]
        p.cpu_of(rows, {(1, 0): 200}, 2, 100, 500)
        self.assertEqual([r["cpu"] for r in rows], [50, 10, 0])     # half a core; born just now; not seen before

    def test_which_container_or_service(self):
        box = "ab" * 32
        for path, out in ((f"/sys/fs/cgroup/lxc/8/ns/system.slice/docker-{box}.scope", (box, None)), (f"0::/lxc/8/ns/docker/{box}", (box, None)), (f"/lxc/8/ns/docker/{box}/init.scope", (box, None)),
                          ("/lxc/8/ns/system.slice/cron.service", (None, "cron")), ("/lxc/8/ns/system.slice/system-getty.slice/getty@tty1.service", (None, "getty@tty1")), ("/lxc/8/ns/init.scope", (None, None))):
            self.assertEqual(p.unit_of(path), out)

    def test_docker_is_asked_only_for_a_new_container(self):
        p.docker_seen.clear()
        with mock.patch.object(p, "pct", return_value=mock.Mock(stdout="aa music\n")) as m:
            self.assertEqual(p.docker_names(8, set()), {})
            self.assertEqual((p.docker_names(8, {"aa"}), p.docker_names(8, {"aa"})), ({"aa": "music"},) * 2)
        self.assertEqual(m.call_count, 1)

    def test_names(self):
        for cmd, name in (("nginx: worker process", "nginx"), ("/usr/bin/python3 x.py", "python3"), ("", "kthread"), ("-bash", "bash")):
            self.assertEqual(p.proc_name(cmd, "kthread"), name)

    def test_only_a_plain_file_is_read_from_a_container(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "real").write_text("root:x:0:0::/root:/bin/sh\n")
            os.symlink(Path(d, "real"), Path(d, "link"))
            os.mkfifo(Path(d, "pipe"))
            self.assertEqual(p.user_names(p.small_file(Path(d, "real"))), {0: "root"})
            self.assertEqual((p.small_file(Path(d, "link")), p.small_file(Path(d, "pipe"))), ("", ""))

    def test_reads_here_and_shares_the_answer(self):
        p.proc_last.clear()
        with mock.patch.object(p, "console_guest", return_value={"type": "host"}):
            out = p.processes(0)
            self.assertIs(p.processes(0), out)
        me = next(r for r in out["rows"] if r["pid"] == os.getpid())
        self.assertGreater(me["mem"], 0)

    def test_refused_when_off_or_without_agent(self):
        for kind, status, err in (("lxc", "stopped", "notrunning"), ("qemu", "running", "procagent")):
            p.proc_last.clear()
            with mock.patch.object(p, "console_guest", return_value={"id": 9, "type": kind, "status": status}), \
                 mock.patch.object(p.subprocess, "run", return_value=mock.Mock(stdout="", stderr="x", returncode=255)), self.assertRaises(p.Refuse) as e:
                p.processes(9)
            self.assertEqual(e.exception.out["error"], err)


class NetworkChart(unittest.TestCase):
    """The network chart beyond ten minutes: what Proxmox recorded, averaged into at most 240 points."""
    def test_points(self):
        rows = [{"time": t, "netin": 100, "netout": 50} for t in range(0, 86400, 60)] + [{"time": 86400}]
        r = p.net_points(rows, 1440, 86400)
        self.assertEqual((r["step"], len(r["points"]), r["points"][5][1:]), (360, 240, [100, 50]))
        self.assertEqual(p.net_points(rows, 30, 86400)["step"], 60)
        self.assertTrue(all(q[0] >= 86400 - 1800 for q in p.net_points(rows, 30, 86400)["points"]))
        self.assertEqual(p.net_points([], 60, 86400)["points"], [])

    def test_hole_stays_a_hole(self):
        rows = [{"time": t, "netin": 1, "netout": 1} for t in range(0, 3600, 60) if not 600 <= t < 1800]
        times = [q[0] for q in p.net_points(rows, 60, 3600)["points"]]
        self.assertEqual(max(b - a for a, b in zip(times, times[1:])), 1260)

    def test_asks_proxmox_once(self):
        p.net_cache.clear()
        with mock.patch.object(p, "pve", return_value=[]) as m:
            p.net_history(10080), p.net_history(10080)
        self.assertEqual(m.call_count, 1)
        self.assertIn("timeframe=week", m.call_args[0][1])

    def test_cpu_comes_along(self):
        p.net_cache.clear()
        now = 1_000_000 * 60
        rows = [{"time": now - 60 * k, "cpu": .05} for k in range(30)]   # no network reading: the CPU still has its line
        with mock.patch.object(p, "pve", return_value=rows), mock.patch.object(p.time, "time", return_value=now):
            r = p.net_history(30)
        self.assertEqual((r["points"], len(r["cpu"]), r["cpu"][3][1]), ([], 30, .05))
        p.net_cache.clear()

    def test_live_cpu_is_the_mean_of_four_seconds(self):
        ticks = iter([(100 * k, 100 * k - 10 * k) for k in range(1, 9)])
        with mock.patch.object(p, "cpu_log", []) as log, mock.patch.object(p, "cpu_ticks", lambda: next(ticks)), \
             mock.patch.object(p.time, "sleep", side_effect=[None] * 7 + [SystemExit]), self.assertRaises(SystemExit):
            p.poll_cpu()
        self.assertEqual([v for _, v in log], [.1, .1])

    def test_cpu_chart_off_keeps_no_readings(self):
        ticks = iter([(100 * k, 100 * k - 10 * k) for k in range(1, 9)])
        with mock.patch.object(p, "cpu_log", [[1, .5]]) as log, mock.patch.object(p, "cpu_ticks", lambda: next(ticks)), mock.patch.object(p, "watch", {"net": True, "cpu": False}), \
             mock.patch.object(p.time, "sleep", side_effect=[None] * 7 + [SystemExit]), self.assertRaises(SystemExit):
            p.poll_cpu()
        self.assertEqual(log, [])
        self.assertAlmostEqual(p.host_cpu["cpu"], .1)   # the live number of the host stays

    def test_same_periods_in_the_page(self):
        js = (Path(p.__file__).parent / "web/index.html").read_text()
        self.assertEqual([*p.SPANS], json.loads(js.split("SPANS=")[1].split("]")[0] + "]"))
        self.assertEqual(max(k for k, v in p.SPANS.items() if not v), int(js.split("LIVE=")[1].split(",")[0]))

    def test_kept_with_the_preferences(self):
        d = {"theme": "nord", "language": "en-US", "collapsed": [], "login": None}
        p.save_prefs("rui@pam", {**d, "network": 1440})
        p.save_prefs("rui@pam", d)
        self.assertEqual(p.read_prefs()["rui@pam"]["network"], 1440)
        for bad in (7, "60", True, None):
            with self.assertRaises(p.Refuse):
                p.save_prefs("rui@pam", {**d, "network": bad})


class Backgrounds(unittest.TestCase):
    """Each theme can wear another background; the choice travels with the person's preferences."""
    def test_every_theme_has_its_collection(self):
        js = (Path(p.__file__).parent / "web/theme.js").read_text()
        block = lambda name: dict(re.findall(r"^(\w+):'([^']*)'", js.split(f"const {name}={{")[1].split("};")[0], re.M))
        own, also = block("SCENES"), block("ALSO")
        slugs = {k: ["x-" + x.split(",")[0].lower().replace(" ", "-") for x in v.split("|")] for k, v in own.items()}
        self.assertEqual(set(own), set(also))
        for k, v in also.items():
            lent = [x.split("/") for x in v.split()]
            self.assertTrue(all("x-" + s in slugs[f] for f, s in lent), k)
            every = slugs[k] + ["x-" + s for _, s in lent]
            self.assertEqual((len(every), len(set(every))), (8, 8), k)
            self.assertTrue(all(re.fullmatch(r"x-[a-z0-9-]{1,30}", s) for s in every), k)

    def save(self, **more):
        p.save_prefs("ana@pam", {"theme": "nord", "language": "en-US", "collapsed": [], "login": None, **more})
        return p.read_prefs()["ana@pam"]["backgrounds"]

    def test_saved_and_kept(self):
        b = {"nord": {"color": "teal", "pattern": "dots"}}
        self.assertEqual(self.save(backgrounds=b), b)
        self.assertEqual(self.save(), b)     # a page opened before the update does not know about it
        b = {"nord": {"color": "x-violet-lights", "pattern": "own"}}     # from the theme's own collection
        self.assertEqual(self.save(backgrounds=b), b)
        self.assertEqual(self.save(backgrounds={}), {})

    def test_refused(self):
        for b in ([], {"nord": "teal"}, {"nord": {"color": "beige", "pattern": "own"}}, {"nord": {"color": "teal"}}, {"nord": {"color": "x-<b>", "pattern": "own"}}, {"nord": {"color": ["teal"], "pattern": "own"}}, {"No rd": {"color": "teal", "pattern": "own"}},
                  {"nord": {"color": "teal", "pattern": ["dots"]}}, {"nord": {"color": "teal", "pattern": "own", "x": 1}}):
            with self.assertRaises(p.Refuse):
                self.save(backgrounds=b)

    def test_same_choices_in_the_page(self):
        js = (Path(p.__file__).parent / "web/theme.js").read_text()
        self.assertEqual([*p.PATTERNS], json.loads(js.split("PATTERNS=")[1].split(";")[0].replace("'", '"')))
        hues = [x.split(":")[0] for x in js.split("HUES={")[1].split("}")[0].split(",")]
        self.assertEqual([*p.BACKS], ["own", "deep", "soft", *hues])


class Heat(Base):
    SOFT = {"id": "h-00000001", "name": "soft", "temp": 59, "rps": None, "down": [[90, 5], [80, 5], [70, 5], [60, 5]]}
    HARD = {"id": "h-00000002", "name": "hard", "temp": 63, "rps": 50, "down": [[60, 5], [50, 5], [40, 5]]}

    def conf(self, *l, **k):
        return p.clean_heat({**p.NO_HEAT, "on": True, "profiles": list(l), **k})

    def walk(self, conf, *seen, start=100, gap=5):
        now, out = {**p.COOL, "limit": start}, []
        for i, (temp, rps) in enumerate(seen):
            now = p.heat_step(conf, now, temp, rps, 1000 + i * gap)
            out.append(now["limit"])
        return out, now

    def test_two_profiles(self):
        c = self.conf(self.SOFT, self.HARD)
        self.assertEqual(self.walk(c, (58.9, 49.9))[0], [100])
        self.assertEqual(self.walk(c, *[(59, 30)] * 6)[0], [90, 80, 70, 60, 60, 60])
        self.assertEqual(self.walk(c, *[(63, 30)] * 4)[0], [60, 50, 40, 40])
        self.assertEqual(self.walk(c, (59, 30), (63, 30), (60, 30))[0], [90, 60, 60])
        self.assertEqual(self.walk(c, (60, 30), start=40)[0], [40])   # the soft one never raises what the hard one cut
        self.assertEqual(self.walk(c, (50, 50))[1]["by"], "hard")

    def test_each_step_has_its_wait(self):
        slow = {**self.SOFT, "down": [[70, 10], [90, 5], [50, 1]]}   # any order
        self.assertEqual(self.walk(self.conf(slow), *[(60, 0)] * 17, gap=1)[0], [90] * 5 + [70] * 10 + [50] * 2)
        c = self.conf({**self.SOFT, "down": [[90, 60], [80, 60]]}, self.HARD)
        self.assertEqual(self.walk(c, (60, 0), (60, 0), (63, 0), (63, 0))[0], [90, 90, 60, 50])   # one profile's wait doesn't hold the other

    def test_only_one_trigger(self):
        fan, heat = self.conf({**self.HARD, "temp": None}), self.conf({**self.HARD, "rps": None})
        self.assertEqual((self.walk(fan, (99, 49))[0], self.walk(fan, (30, 50))[0]), ([100], [60]))
        self.assertEqual((self.walk(heat, (62, 99))[0], self.walk(heat, (63, None))[0]), ([100], [60]))

    def test_way_back(self):
        c = self.conf(self.SOFT, up=[[100, 20], [90, 10], [70, 5]])
        self.assertEqual(self.walk(c, *[(50, 30)] * 9, start=60)[0], [60, 70, 70, 90, 90, 90, 90, 100, 100])
        self.assertEqual(self.walk(c, (50, 1), (50, 1), (59, 1), (50, 1), (50, 1), (50, 1), start=80)[0], [80, 80, 70, 70, 70, 90])   # heat starts the wait over
        self.assertIsNone(self.walk(c, *[(50, 30)] * 5, start=95)[1]["by"])
        self.assertEqual(self.walk(c, *[(None, None)] * 9, start=80)[0], [80] * 9)   # blind: stays

    def test_a_profile_holds_only_down_to_its_lowest_step(self):
        mild = {**self.SOFT, "down": [[95, 5], [90, 5]]}
        up = [[60, 5], [80, 5], [100, 5]]
        c = self.conf(mild, self.HARD, up=up)
        out, now = self.walk(c, *[(61, 30)] * 7, start=50)
        self.assertEqual((out, now["by"]), ([50, 60, 80, 90, 90, 90, 90], "soft"))   # never above its own lowest step, even if the way up skips it
        self.assertEqual(self.walk(c, *[(61, 30)] * 3, (63, 30), (61, 30), (61, 30), start=50)[0], [50, 60, 80, 60, 60, 80])   # the hard one still cuts, and the wait starts over
        self.assertEqual(self.walk(c, *[(63, 30)] * 4, start=40)[0], [40] * 4)
        self.assertEqual(self.walk(c, *[(61, 30)] * 4, *[(50, 30)] * 3, start=50)[0], [50, 60, 80, 90, 90, 100, 100])

    def test_next_check(self):
        c = self.conf(self.SOFT, every=30, up=[[80, 7], [100, 90]])
        for now, want in (({}, 30), ({"hold": {"x": 104}}, 4), ({"limit": 60, "cold": 100}, 7), ({"limit": 80, "cold": 100}, 30), ({"hold": {"x": 100.2}}, 1), ({"hold": {"x": 99}}, 30)):
            self.assertEqual(p.heat_wait(c, {**p.COOL, **now}, 100), want)

    def test_bad_values(self):
        for x in ({"temp": None, "rps": None}, {"temp": 29}, {"temp": 101}, {"temp": 59.5}, {"rps": 0}, {"name": " "}, {"id": "../x"}, {"down": []}, {"down": [60]}, {"down": 60},
                  {"down": [[19, 5]]}, {"down": [[100, 5]]}, {"down": [[60, 0]]}, {"down": [[60, 3601]]}, {"down": [[True, 5]]}, {"down": [[60, 5], [60, 9]]}, {"down": [[n, 5] for n in range(20, 41)]}):
            self.refused("heat", p.clean_heat, {**p.NO_HEAT, "profiles": [{**self.HARD, **x}]})
        for x in ({"every": 1}, {"up": []}, {"up": [[90, 5]]}, {"up": None}, {"on": 1}, {"profiles": None}, {"profiles": [self.SOFT] * 2}):
            self.refused("heat", p.clean_heat, {**p.NO_HEAT, **x})
        self.refused("setfile", p.clean_heat, {}, "setfile")

    def test_writes_only_when_on(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "pct")
            f.write_text("77")
            waits, clock = [], [1000]

            def wait(n):
                waits.append((n, f.read_text()))
                clock[0] += n or 0
                if len(waits) == 2:
                    p.save_heat(self.conf(self.SOFT))
                elif len(waits) == 4:
                    p.save_heat({**p.heat, "on": False})
                elif len(waits) == 5:
                    f.unlink()
            with mock.patch.multiple(p, HEAT_PCT=f, HEAT_FILE=Path(d, "c.json"), heat=p.NO_HEAT, heat_now=p.COOL, cpu_temp=lambda: 60.0, fan=lambda: None), \
                    mock.patch.object(p.heat_poke, "wait", wait), mock.patch.object(p.time, "monotonic", lambda: clock[0]):
                p.poll_heat()
            self.assertEqual(waits, [(None, "77"), (None, "77"), (5, "90"), (5, "80"), (None, "100")])


class Schedules(Base):
    A, B = {"vmid": 1, "kind": "docker", "name": "web"}, {"vmid": 1, "kind": "service", "name": "cron"}
    NIGHT = [{"action": "stop", "at": "23:00", "days": [0, 1, 2, 3, 4]}, {"action": "start", "at": "07:00", "days": [4, 0, 0, 1]}]

    def setUp(self):
        super().setUp()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.started = []
        m = mock.patch.multiple(p, STACKS_FILE=Path(d.name, "s.json"), stacks=[], jobs={}, inner={1: {"items": []}}, missing={})
        m.start()
        self.addCleanup(m.stop)

    def add(self, name="Night", items=None, **k):
        return p.stack_action("/api/stacks", {"name": name, "items": [self.A] if items is None else items, "sched": True, "on": True, "rules": self.NIGHT, **k})["id"]

    @staticmethod
    def at(day, h, m=0, s=0):
        return p.time.mktime((2024, 1, day, h, m, s, 0, 0, -1))   # January 1, 2024 was a Monday

    def test_saves_and_keeps_the_times(self):
        i = self.add()
        self.assertEqual(p.stacks[0]["rules"], [{"action": "start", "at": "07:00", "days": [0, 1, 4]}, self.NIGHT[0]])
        p.stack_action("/api/stacks", {"id": i, "name": "Night", "items": [self.A, self.B]})   # the menu sends only the items
        self.assertEqual((len(p.stacks[0]["items"]), len(p.stacks[0]["rules"]), p.stacks[0]["on"], p.stacks[0]["sched"]), (2, 2, True, True))
        self.assertEqual(json.loads(p.STACKS_FILE.read_text()), p.stacks)

    def test_start_is_always_above_stop(self):
        r = lambda a, at: {"action": a, "at": at, "days": [0]}
        self.add(rules=[r("stop", "01:00"), r("start", "09:00"), r("stop", "00:30"), r("start", "06:00")])
        self.assertEqual([(x["action"], x["at"]) for x in p.stacks[0]["rules"]], [("start", "06:00"), ("start", "09:00"), ("stop", "00:30"), ("stop", "01:00")])

    def test_kind_never_changes(self):
        i = p.stack_action("/api/stacks", {"name": "plain", "items": [self.A]})["id"]
        p.stack_action("/api/stacks", {"id": i, "name": "plain", "items": [self.A], "sched": True, "on": True, "rules": self.NIGHT})
        self.assertEqual(p.stacks, [{"id": i, "name": "plain", "items": [self.A]}])

    def test_an_item_is_in_one_schedule_only(self):
        first = self.add()
        p.stack_action("/api/stacks", {"name": "plain", "items": [self.A]})   # ordinary stacks may repeat it
        with self.assertRaises(p.Refuse) as e:
            self.add("Other")
        self.assertEqual(e.exception.out, {"error": "inschedule", "item": "web", "stack": "Night"})
        other = self.add("Other", [self.B])
        self.refused("inschedule", p.stack_action, "/api/stacks", {"id": first, "name": "Night", "items": [self.A, self.B]})
        p.stack_action("/api/stacks/apagar", {"id": other})
        p.stack_action("/api/stacks", {"id": first, "name": "Night", "items": [self.A, self.B]})

    def test_restoring_a_file_keeps_the_rule(self):
        self.add()
        x = {"id": "s-" + "0" * 12, "name": "File", "items": [self.A], "sched": True, "on": True, "rules": []}
        self.refused("inschedule", p.restore_settings, {"themes": [], "stacks": [x]})
        self.assertEqual(len(p.stacks), 1)

    def test_bad_times(self):
        ok = self.NIGHT[0]
        for r in ({"action": "restart"}, {"at": "24:00"}, {"at": "7:00"}, {"at": "07:00\n"}, {"at": None}, {"days": []}, {"days": [7]}, {"days": [True]}, {"days": "0"}):
            with self.assertRaises(p.Refuse, msg=r) as e:
                self.add(rules=[{**ok, **r}])
            self.assertEqual(e.exception.out["error"], "stack")
        for k in ({"rules": None}, {"on": 1}, {"sched": 1}, {"rules": [ok] * (p.MAX_RULES + 1)}):
            with self.assertRaises(p.Refuse, msg=k):
                self.add(**k)
        with self.assertRaises(p.Refuse) as e:
            self.add(rules=[ok, {"action": "start", "at": "23:00", "days": [4, 5]}])
        self.assertEqual(e.exception.out, {"error": "samehour", "time": "23:00"})
        self.add(rules=[ok, {"action": "start", "at": "23:00", "days": [5, 6]}])

    def test_next(self):
        self.add()
        s = p.stacks[0]
        self.assertEqual(p.next_rule(s, self.at(1, 6, 59)), {"action": "start", "day": 0, "at": "07:00"})
        self.assertEqual(p.next_rule(s, self.at(1, 7)), {"action": "stop", "day": 0, "at": "23:00"})
        self.assertEqual(p.next_rule(s, self.at(5, 23)), {"action": "start", "day": 0, "at": "07:00"})   # Friday night: Monday morning
        one = {**s, "rules": [{"action": "stop", "at": "23:00", "days": [0]}]}
        self.assertEqual(p.next_rule(one, self.at(1, 23, 30)), {"action": "stop", "day": 0, "at": "23:00"})
        self.assertIsNone(p.next_rule({**s, "on": False}, self.at(1, 7)))
        self.assertIsNone(p.next_rule({**s, "rules": []}, self.at(1, 7)))

    def test_due(self):
        i = self.add()
        due = lambda a, b: p.due_rules(p.stacks, a, b)
        self.assertEqual(due(self.at(1, 22, 59, 5), self.at(1, 22, 59, 50)), {})
        self.assertEqual(due(self.at(1, 22, 59, 50), self.at(1, 23, 0, 1)), {i: "stop"})
        self.assertEqual(due(self.at(1, 23, 0, 1), self.at(1, 23, 0, 40)), {})      # once per time
        self.assertEqual(due(self.at(6, 22), self.at(7, 12)), {})                    # weekend
        self.assertEqual(due(self.at(1, 22), self.at(1, 23, 50)), {i: "stop"})      # a little late
        self.assertEqual(due(self.at(1, 22), self.at(2, 6)), {})                     # too late to stop
        self.assertEqual(due(self.at(1, 22), self.at(2, 9)), {i: "start"})          # only the last one missed
        self.assertEqual(due(0, self.at(2, 9)), {i: "start"})                        # a very old mark looks back one day only
        p.stack_action("/api/stacks", {"id": i, "name": "Night", "items": [self.A], "on": False, "rules": self.NIGHT})
        self.assertEqual(due(self.at(1, 22, 59), self.at(1, 23, 1)), {})

    def tick(self, waiting, last, now):
        with mock.patch.object(p, "stack_start", lambda i, a, auto=False: self.started.append((i, a, auto))):
            return p.agenda_tick(waiting, last, now)

    def test_waits_for_the_machines(self):
        i, w, t = self.add(), {}, self.at(2, 7)
        with mock.patch.dict(p.state, updated=1), mock.patch.object(p, "inner", {}):
            last = self.tick(w, t - 60, t)
            self.tick(w, last, t + 5)
            self.assertEqual((self.started, list(w)), ([], [i]))
            p.inner[1] = {"items": []}
            self.tick(w, t + 5, t + 10)
            self.assertEqual((self.started, w), ([(i, "start", True)], {}))
            p.inner.clear()
            self.tick(w, t - 60, t)
            self.tick(w, t, t + p.AGENDA_WAIT)   # never answered: tries anyway, and the card shows the error
            self.assertEqual(len(self.started), 2)

    def test_removed_or_paused_meanwhile(self):
        i, w, t = self.add(), {}, self.at(2, 7)
        with mock.patch.dict(p.state, updated=1):
            self.tick(w, t - 60, t)
            p.stack_action("/api/stacks/apagar", {"id": i})
            self.tick(w, t, t + 5)
        self.assertEqual((self.started, w), ([], {}))
        self.assertEqual(self.tick(w, t, t - 7200), t - 7200)   # the clock went back

    def test_runs_in_order_and_skips_a_machine_that_is_off(self):
        ran, off = [], {"vmid": 3, "kind": "docker", "name": "db"}
        i = self.add(items=[self.A, off, self.B])
        done = lambda v, *c, **k: ran.append((v, *c)) or subprocess.CompletedProcess(c, 0, "", "")
        class Now:
            def __init__(self, target, daemon): self.start = target
        with mock.patch.multiple(p, run=done, inspect=lambda v: None, gap_of=lambda v, w: 0, remember_stopped=lambda *a, **k: None), mock.patch.object(p.threading, "Thread", Now):
            p.stack_start(i, "stop", auto=True)
        self.assertEqual([(r[0], r[-1]) for r in ran], [(1, "cron.service"), (1, "web")])
        self.assertEqual((p.jobs[i]["done"], p.jobs[i]["errors"], p.jobs[i]["auto"]), (3, [], True))


REAL_MACHINE_DO = p.machine_do


class MachineTimes(Base):
    """The whole machine on a schedule, and what happens when it meets the schedule of its containers."""
    OFF = {"action": "stop", "at": "23:00", "days": [0]}
    ON = {"action": "start", "at": "07:00", "days": [1]}
    A, NIGHT, add, at = Schedules.A, Schedules.NIGHT, Schedules.add, staticmethod(Schedules.at)

    def setUp(self):
        super().setUp()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.did = []
        self.guest = {"id": 1, "type": "lxc", "status": "running", "uptime": 90000, "name": "box"}
        self.now = self.at(1, 23, 0, 1)
        for m in (mock.patch.multiple(p, STACKS_FILE=Path(d.name, "s.json"), stacks=[], jobs={}, inner={1: {"items": []}}, missing={}),
                  mock.patch.multiple(p, MACHINES_FILE=Path(d.name, "m.json"), machines={}, machine_wait={}, machine_last={}, servers={}),
                  mock.patch.dict(p.state, {"guests": [self.guest], "updated": self.now + 10**6}), mock.patch.object(p, "machine_do", lambda i, a: self.did.append((i, a)))):
            m.start()
            self.addCleanup(m.stop)

    def times(self, **k):
        return p.save_machine("root@pam", {"id": 1, "on": True, "rules": [self.OFF, self.ON], "yield": False, "hold": 10, "near": 10, **k})

    def tick(self, now, last=None):
        p.state["updated"] = now
        p.machines_tick(now - 60 if last is None else last, now)
        return self.did

    def test_acts_on_time_and_keeps_the_result(self):
        self.times()
        self.assertEqual(self.tick(self.at(1, 22, 59, 1)), [])
        self.assertEqual(self.tick(self.now), [(1, "stop")])
        self.assertEqual((p.machine_wait, p.machine_last[1]["error"]), ({}, None))
        self.assertEqual(p.next_rule(p.machines[1], self.now), {"action": "start", "day": 1, "at": "07:00"})

    def test_waits_after_the_machine_starts(self):
        self.times()
        self.guest["uptime"] = 120
        self.assertEqual(self.tick(self.now), [])
        self.assertEqual(p.machine_info(1)["wait"], {"action": "stop", "why": "hold"})
        self.assertEqual(self.tick(self.now + 420), [])
        self.assertEqual(self.tick(self.now + 500), [(1, "stop")])

    def test_waits_after_a_schedule_starts_something(self):
        self.add(rules=[{"action": "start", "at": "22:55", "days": [0]}])
        self.times()
        self.assertEqual(self.tick(self.now), [])
        self.assertEqual(self.tick(self.at(1, 23, 4)), [])
        self.assertEqual(self.tick(self.at(1, 23, 5)), [(1, "stop")])   # the machine comes first

    def test_gives_way_to_the_containers(self):
        self.add(rules=[{"action": "start", "at": "20:00", "days": [0]}, {"action": "stop", "at": "01:00", "days": [1]}])
        self.times(**{"yield": True})
        self.assertEqual(self.tick(self.now), [])
        self.assertEqual(p.machine_wait[1]["why"], "yield")
        self.assertEqual(self.tick(self.at(2, 0, 59)), [])
        self.assertEqual(self.tick(self.at(2, 1, 0)), [(1, "stop")])

    def test_never_waits_for_a_schedule_without_an_end(self):
        self.add(rules=[{"action": "start", "at": "20:00", "days": [0]}])
        self.times(**{"yield": True})
        self.assertEqual(self.tick(self.now), [(1, "stop")])

    def test_a_newer_time_replaces_the_one_that_waits(self):
        self.times(hold=240)
        self.guest["uptime"] = 60
        self.tick(self.now)
        self.times(hold=240, rules=[self.OFF, {"action": "start", "at": "23:30", "days": [0]}])
        self.tick(self.at(1, 23, 30, 1))
        self.assertEqual((self.did, p.machine_wait), ([(1, "start")], {}))

    def test_a_busy_machine_is_tried_again(self):
        self.times()
        with mock.patch.object(p, "machine_do", mock.Mock(side_effect=p.Refuse("locked", lock="backup"))):
            self.tick(self.now)
            self.assertEqual(p.machine_wait[1]["why"], "busy")
            self.tick(self.now + p.LATE + 5)
        self.assertEqual((p.machine_wait, p.machine_last[1]["error"]), ({}, "locked"))

    def test_already_as_asked(self):
        self.times()
        with mock.patch.object(p, "machine_do", mock.Mock(side_effect=p.Refuse("stopped"))):
            self.tick(self.now)
        self.assertIsNone(p.machine_last[1]["error"])

    def test_paused_or_removed_times_do_nothing(self):
        self.times(on=False)
        self.assertEqual(self.tick(self.now), [])
        self.times(rules=[])
        self.assertEqual((p.machines, json.loads(p.MACHINES_FILE.read_text())), ({}, {}))

    def test_clashes(self):
        kinds = lambda **k: [(c["kind"], c["stack"], c["at"], c["other"], c["days"]) for c in self.times(check=True, **k)["clashes"]]
        self.assertEqual(kinds(), [])
        self.assertEqual(p.machines, {})
        i = self.add(rules=[{"action": "start", "at": "23:05", "days": [0]}])
        self.assertEqual(kinds(), [("near", "Night", "23:00", "23:05", [0])])
        self.assertEqual(kinds(near=2), [("off", "Night", "23:00", "23:05", [0])])
        self.assertEqual(kinds(on=False), [])
        p.stack_action("/api/stacks/apagar", {"id": i})
        self.assertEqual(kinds(rules=[self.OFF, {"action": "start", "at": "22:58", "days": [0]}]), [("own", None, "23:00", "22:58", [0])])
        self.assertEqual(kinds(rules=[{"action": "stop", "at": "00:02", "days": [0]}, {"action": "start", "at": "23:58", "days": [6]}]), [("own", None, "00:02", "23:58", [0])])   # across the week
        self.times()
        self.assertEqual([c["vmid"] for c in p.stack_action("/api/stacks", {"name": "x", "items": [self.A], "sched": True, "on": True, "rules": [{"action": "start", "at": "23:01", "days": [0]}]})["clashes"]], [1])

    def test_restart(self):
        again = {"action": "reboot", "at": "23:00", "days": [0]}
        self.times(rules=[again], hold=0)
        self.assertEqual(self.tick(self.now), [(1, "reboot")])
        self.did.clear()
        self.guest["uptime"] = 60
        self.times(rules=[again])
        self.assertEqual((self.tick(self.now), p.machine_wait[1]["why"]), ([], "hold"))
        self.add(rules=[{"action": "start", "at": "23:05", "days": [0]}])
        self.assertEqual([(c["kind"], c["action"]) for c in self.times(rules=[again], check=True)["clashes"]], [("near", "reboot")])
        self.assertEqual(p.due_rules([{"id": 1, "sched": True, "on": True, "rules": [again]}], self.now - 60, self.now + p.LATE + 60), {})   # too late to restart
        with self.assertRaises(p.Refuse):
            self.add("Containers", rules=[again])   # containers keep to on and off

    def test_kinds_of_start(self):
        self.did, now = [], {}
        with mock.patch.multiple(p, guest_action=lambda i, a: self.did.append(a), pve=lambda *a, **k: now, slow={}):
            for now in ({"status": "stopped"}, {"status": "stopped", "lock": "suspended"}, {"status": "running", "qmpstatus": "paused"}, {"status": "running", "qmpstatus": "running"}):
                ok = []
                for a in p.UPS[1:]:
                    try:
                        REAL_MACHINE_DO(1, a)
                        ok.append(a)
                    except p.Refuse as e:
                        self.assertEqual(e.out["error"], "notstate")
                self.assertEqual(ok, {"stopped": ["startdisk" if now.get("lock") else "startoff"], "running": ["startram"] if now.get("qmpstatus") == "paused" else []}[now["status"]])
            self.did.clear()
            for a in ("start", "hibernate", "suspend"):
                REAL_MACHINE_DO(1, a)
            self.assertEqual(self.did, ["start", "hibernate", "suspend"])

    def test_only_vms_sleep(self):
        sleep = {"action": "hibernate", "at": "23:00", "days": [0]}
        with mock.patch.object(p, "is_vm", lambda i: False), self.assertRaises(p.Refuse) as e:
            self.times(rules=[sleep])
        self.assertEqual(e.exception.out["error"], "vmonly")
        self.add(rules=[{"action": "start", "at": "23:05", "days": [0]}])
        with mock.patch.multiple(p, is_vm=lambda i: True, can_hibernate=lambda i: False), self.assertRaises(p.Refuse) as e:
            self.times(rules=[sleep])
        self.assertEqual(e.exception.out["error"], "nohibernate")
        with mock.patch.multiple(p, is_vm=lambda i: True, can_hibernate=lambda i: True):
            self.assertEqual([(c["kind"], c["action"]) for c in self.times(rules=[sleep, {**self.ON, "action": "startdisk"}])["clashes"]], [("near", "hibernate")])
        self.assertEqual(p.machines[1]["rules"][0]["action"], "startdisk")   # every start above the rest
        self.assertEqual(p.due_rules([{"id": 1, "sched": True, "on": True, "rules": [{**self.ON, "action": "startram"}]}], self.at(2, 6, 59), self.at(2, 6, 59) + 2 * p.LATE), {1: "startram"})   # late starts still count

    def test_a_resumed_vm_is_held_too(self):
        self.times()
        p.machine_last[1] = {"action": "startram", "time": self.now - 60, "error": None, "same": False}   # its uptime counts from before
        self.assertEqual((self.tick(self.now), p.machine_wait[1]["why"]), ([], "hold"))
        p.machine_wait.clear()
        p.machine_last[1]["same"] = True   # nothing was started then
        self.assertEqual(self.tick(self.now), [(1, "stop")])

    def test_what_each_action_calls(self):
        self.did = []
        far, note = p.EXT + 1, lambda k: lambda i, a, *x, **y: self.did.append((k, a)) or subprocess.CompletedProcess(a, 0, "", "")
        with mock.patch.multiple(p, guest_action=note("guest"), slow_stop=note("slow"), in_apt=note("ssh"), usual=lambda i: {"id": "p-1"} if i == 2 else None, boxes={2: [1, 2]}, slow={}):
            for i in (1, 2, far):
                for a in ("stop", "reboot"):
                    REAL_MACHINE_DO(i, a)
        self.assertEqual(self.did, [("guest", "shutdown"), ("guest", "reboot"), ("slow", "shutdown"), ("slow", "reboot"), ("ssh", p.APT_OFF), ("ssh", p.APT_REBOOT)])

    def test_a_remote_machine_never_turns_on(self):
        far = p.EXT + 1
        with mock.patch.dict(p.servers, {far: {"id": far, "name": "far", "host": "h", "port": 22, "user": "root"}}), mock.patch.object(p, "require") as need:
            self.refused("remotestart", p.save_machine, "u", {"id": far, "on": True, "rules": [self.ON], "yield": False, "hold": 0, "near": 0})
            p.save_machine("u", {"id": far, "on": True, "rules": [self.OFF, {**self.OFF, "action": "reboot", "at": "04:00"}], "yield": False, "hold": 0, "near": 0})
            need.assert_called_with("u", "inside")

    def test_bad_values(self):
        for k in ({"hold": -1}, {"near": 241}, {"hold": True}, {"yield": 1}, {"on": None}, {"rules": "x"}):
            with self.assertRaises(p.Refuse, msg=k) as e:
                self.times(**k)
            self.assertIn(e.exception.out["error"], ("machine", "stack"))
        with self.assertRaises(p.Refuse) as e:
            self.times(rules=[self.OFF, {**self.OFF, "action": "start"}])
        self.assertEqual(e.exception.out["error"], "samehour")
        with self.assertRaises(p.Refuse):
            self.times(id=2)

    def test_restored_from_a_file(self):
        self.times()
        kept, p.machines = {str(k): v for k, v in p.machines.items()}, {}
        with mock.patch.multiple(p, THEMES_FILE=Path(p.MACHINES_FILE.parent, "t.json")):
            p.restore_settings({"themes": [], "machines": kept})
        self.assertEqual(p.machines[1]["rules"][0]["action"], "start")
        self.refused("setfile", p.restore_settings, {"themes": [], "machines": {"1": {"on": True}}})


class BackupTab(unittest.TestCase):
    OK = {"schedule": "sat 04:10", "storage": "pbs", "pick": "vmid", "vmid": [101, 108], "enabled": True}
    J = {"id": "job-a", "type": "vzdump", "schedule": "02:00", "storage": "pbs", "vmid": "101,108", "enabled": 1, "comment": "x", "bwlimit": 5, "script": "/hook", "quiet": 1}
    LOG = ["INFO: starting new backup job: vzdump 7 8 --storage pbs --mode snapshot", "INFO: Starting Backup of VM 7 (qemu)", "INFO:  26% (8.4 GiB of 32.0 GiB) in 3s, read: 1 GiB/s"]

    def refused(self, code, f, *a):
        with self.assertRaises(p.Refuse) as e:
            f(*a)
        self.assertEqual(e.exception.out["error"], code)
        return e.exception.out

    def test_fields_become_proxmox_options(self):
        c = p.clean_job({**self.OK, "notes-template": "a\\b\n{{guestname}}", "prune-backups": {"keep-last": 7}, "performance": {"max-workers": 4}, "fleecing": {"enabled": True, "storage": "local"},
                         "exclude-path": ["/tmp/a b"], "bwlimit": 0, "comment": " x "})
        self.assertEqual(c, {"schedule": "sat 04:10", "storage": "pbs", "comment": "x", "vmid": "101,108", "bwlimit": 0, "enabled": 1, "notes-template": "a\\\\b\\n{{guestname}}", "prune-backups": "keep-last=7",
                             "performance": "max-workers=4", "fleecing": "enabled=1,storage=local", "exclude-path": ["/tmp/a b"]})
        self.assertEqual(p.clean_job({**self.OK, "pick": "exclude", "exclude": [9]})["all"], 1)
        self.assertNotIn("vmid", p.clean_job({**self.OK, "pick": "all"}))

    def test_round_trip(self):
        for j in (self.J, {"id": "job-b", "schedule": "daily", "storage": "s", "all": 1, "exclude": "5", "enabled": 0, "notes-template": "a\\nb", "fleecing": {"enabled": "1", "storage": "x"}, "prune-backups": {"keep-all": "1"},
                           "performance": {"pbs-entries-max": "99"}, "exclude-path": ["/a"], "protected": 1, "stdexcludes": 0}):
            back = p.clean_job(p.show_job(j))
            for k, v in j.items():
                if k in p.JOB_KEYS:
                    self.assertEqual(str(back[k]), p.props(v) if isinstance(v, dict) else str(v), k)
        self.assertEqual(p.show_job(self.J)["other"], ["quiet"])

    def test_bad_fields_are_named(self):
        for k, v in (("schedule", ""), ("schedule", "a\nb"), ("storage", "--x"), ("storage", None), ("vmid", []), ("vmid", ["1"]), ("pick", "x"), ("mode", "x"), ("bwlimit", -1), ("bwlimit", True), ("prune-backups", {"keep-x": 1}),
                     ("prune-backups", {"keep-last": 0}), ("prune-backups", {}), ("performance", {"max-workers": 999}), ("fleecing", {"enabled": 1}), ("fleecing", {"enabled": True, "storage": "a,b"}), ("exclude-path", ["a\0"]), ("node", "a b"),
                     ("script", "x"), ("protected", "1"), ("notes-template", "\0")):
            self.assertEqual(self.refused("jobfield", p.clean_job, {**self.OK, k: v})["field"], k)

    def act(self, what, d, user="root@pam"):
        sent = []
        with mock.patch.multiple(p, raw_jobs=lambda: {"job-a": self.J}, require=lambda *a: None, as_root=lambda m, u, **o: sent.append((m, u, o))):
            p.job_action("/api/backup/" + what, d, user)
        return sent

    def test_update_clears_only_what_was_there_and_keeps_the_rest(self):
        (m, u, o), = self.act("agendamento", {**self.OK, "id": "job-a", "script": "/hook"})
        self.assertEqual((m, u, o["delete"], o["script"]), ("set", "/cluster/backup/job-a", "bwlimit,comment", "/hook"))
        (_, _, o), = self.act("agendamento", {**self.OK, "id": "job-a", "script": "/hook"}, "me@pve")
        self.assertNotIn("script", o)     # Proxmox would refuse it from anyone else; it stays as it is
        self.assertNotIn("script", o["delete"])
        self.refused("rootonly", self.act, "agendamento", {**self.OK, "id": "job-a", "script": "/other"}, "me@pve")
        self.refused("rootonly", self.act, "agendamento", {**self.OK, "id": "job-a"}, "me@pve")

    def test_create_pause_delete(self):
        self.assertEqual(self.act("agendamento", {**self.OK, "new": True, "id": "job-b"})[0][::2], ("create", {"id": "job-b", **p.clean_job(self.OK)}))
        self.assertRegex(self.act("agendamento", {**self.OK, "new": True})[0][2]["id"], "^backup-[0-9a-f]{8}-[0-9a-f]{4}$")
        self.refused("jobexists", self.act, "agendamento", {**self.OK, "new": True, "id": "job-a"})
        self.assertEqual(self.act("pausar", {"id": "job-a", "enabled": False}), [("set", "/cluster/backup/job-a", {"enabled": 0})])
        self.assertEqual(self.act("apagar", {"id": "job-a"}), [("delete", "/cluster/backup/job-a", {})])
        self.refused("nojob", self.act, "apagar", {"id": "zz"})
        self.refused("jobid", self.act, "apagar", {"id": "../x"})

    def test_run_now_uses_the_schedule_options(self):
        got = []
        with mock.patch.multiple(p, storage_list=lambda: [{"storage": "pbs"}], pve=lambda *a: [{"node": "n1", "status": "online"}], long_task=lambda *a, **k: got.append((a, k)) or {"id": "w"}), mock.patch.dict(p.work, clear=True):
            self.refused("rootonly", p.run_job, self.J, False)
            p.run_job({**self.J, "prune-backups": {"keep-last": "2"}}, True)
            (_, what, steps), k = got[0]
            o = dict(zip(steps[0][3::2], steps[0][4::2]))
            self.assertEqual((what, k, steps[0][2]), ("job", {"job": "job-a"}, "/nodes/n1/vzdump"))
            self.assertEqual((o["--prune-backups"], o["--vmid"], o["--script"]), ("keep-last=2", "101,108", "/hook"))
            self.assertFalse({"--id", "--schedule", "--enabled", "--comment", "--type", "--quiet"} & set(o))
            p.work["w"] = {"what": "job", "end": None}
            self.refused("jobworking", p.run_job, self.J, True)
        with mock.patch.object(p, "storage_list", lambda: [{"storage": "pbs", "disable": 1}]):
            self.refused("storageoff", p.run_job, self.J, True)

    def test_progress(self):
        x = p.progress(self.LOG)
        self.assertEqual((x["pct"], [g["state"] for g in x["guests"]]), (13, ["run", "wait"]))
        l = self.LOG + ["INFO: Finished Backup of VM 7 (00:01:00)", "INFO: Starting Backup of VM 8 (lxc)", "INFO: processed 5.000 GiB in 1m, uploaded 1.000 GiB"]
        x = p.progress(l, None, (), {8: 10 << 30})
        self.assertEqual((x["pct"], x["est"], x["guests"][1]["pct"]), (75, True, 50))
        self.assertEqual(p.progress(l, None, (), {8: 1 << 30})["guests"][1]["pct"], 95)    # bigger than last time: never 100 before the end
        self.assertEqual(p.progress(l, None)["pct"], 50)                                     # no earlier backup to compare with
        self.assertEqual(p.progress(l + ["INFO: Finished Backup of VM 8 (00:01:00)"], "OK")["pct"], 100)
        x = p.progress(l + ["ERROR: Backup of VM 8 failed - no space"], "job errors")
        self.assertEqual((x["pct"], x["guests"][1]["state"], x["guests"][1]["error"]), (50, "failed", "no space"))
        self.assertEqual([g["state"] for g in p.progress(self.LOG, "interrupted")["guests"]], ["failed", "skipped"])
        self.assertEqual(p.progress([], None)["pct"], 0)

    def test_header_matches_the_schedule(self):
        h = p.job_header("INFO: starting new backup job: vzdump 108 101 --storage pbs --notes-template '{{guestname}} x' --quiet 1")
        self.assertEqual(h, p.job_key(self.J))
        self.assertEqual(p.job_header("INFO: starting new backup job: vzdump --all 1 --exclude 5 --storage s"), p.job_key({"id": "job-b", "all": 1, "exclude": "5", "storage": "s"}))
        self.assertIsNone(p.job_header("could not activate storage"))

    def test_backup_servers_are_told_apart_and_found_without_a_storage(self):
        ct = lambda i, ip: {"id": i, "type": "lxc", "name": f"m{i}", "status": "running", "ip": ip}
        read = {5: ("c5", "a"), 6: ("c6", "b"), 7: ("c7", "z")}
        stores = [{"storage": "s1", "type": "pbs", "server": "10.0.0.5", "datastore": "a"}, {"storage": "s2", "type": "pbs", "server": "10.0.0.5", "port": 8008, "datastore": "b"},
                  {"storage": "s3", "type": "pbs", "server": "10.0.0.5", "port": 8009, "datastore": "x"}, {"storage": "s4", "type": "pbs", "server": "10.9.9.9", "datastore": "a"}]
        served = {8007: "c5", 8008: "c6", 8009: "elsewhere"}
        fake = lambda i: p.pbs.__setitem__(i, {"cert": read[i][0], "stores": [{"name": read[i][1]}], "error": None, "tried": time.time(), "read": 1})
        with mock.patch.multiple(p, pbs={}, pbs_at={}, storage_list=lambda: stores, read_pbs=fake, read_conf=lambda *a: ({}, {}), served_cert=lambda h, port: served.get(port) if h == "10.0.0.5" else None,
                                 units_now={i: {p.PBS_UNIT: ("loaded", "active", "running")} for i in read}), mock.patch.dict(p.state, guests=[ct(5, "10.0.0.5"), ct(6, "10.0.0.6"), ct(7, "10.0.0.7")]):
            was = {}
            p.look_pbs(was)
            p.look_pbs(was)
            want = {"10.0.0.5:8007": 5, "10.0.0.5:8008": 6, "10.0.0.5:8009": None, "10.9.9.9:8007": None}
            self.assertEqual((p.pbs_at, set(p.pbs)), (want, {5, 6, 7}))     # 7 has no storage and is still there
            served.clear()      # asleep: nobody answers, and what was known stays
            for g in p.state["guests"]:
                g["status"] = "stopped"
            p.units_now.clear()
            p.look_pbs(was)
            self.assertEqual((p.pbs_at, set(p.pbs)), (want, {5, 6, 7}))
            p.state["guests"].pop()     # deleted
            p.look_pbs(was)
            self.assertEqual(set(p.pbs), {5, 6})

    def test_pbs_secrets_never_leave_the_reader(self):
        t = '@ version\n{"version":"4.2","release":"1"}\n@ config/datastore\n[{"name":"d","path":"/p","backend":"bucket=b,client=s,type=s3"}]\n@ config/s3\n[{"id":"s","endpoint":"e","access-key":"AAA","secret-key":"BBB"}]\n' \
            '@ config/remote\n[{"name":"r","host":"h","password":"CCC","auth-id":"DDD"}]\n@ admin/sync\n\n@ end\n'
        x = p.parse_pbs(t)
        self.assertEqual((x["version"], x["stores"][0]["s3"], x["stores"][0]["bucket"], x["s3"], x["remotes"]), ("4.2.1", "s", "b", [{"id": "s", "endpoint": "e"}], [{"name": "r", "host": "h"}]))
        self.assertFalse(any(k in json.dumps(x) for k in ("AAA", "BBB", "CCC", "DDD")))
        self.refused("inner", p.parse_pbs, t.replace("@ end\n", ""))

    def test_only_backup_tasks_can_be_followed_or_stopped(self):
        for u in ("", None, "x", "UPID:n:0:0:0:qmstart:1:root@pam:", "UPID:n:0/../0:0:0:vzdump::root@pam:"):
            self.refused("notask", p.run_lines, u)
            self.refused("notask", p.stop_run, u)
        self.refused("notask", p.find_run, "nope")


class AppView(unittest.TestCase):
    def setUp(self):
        for n, v in {"apps": p.NO_APPS, "write_private": lambda *a: None}.items():
            m = mock.patch.object(p, n, v)
            m.start()
            self.addCleanup(m.stop)
        self.one = {"name": " Films ", "url": "https://films.example.com/x?a=1#b", "vmid": 1, "container": "films", "port": 80}

    def refused(self, code, f, *a):
        with self.assertRaises(p.Refuse) as e:
            f(*a)
        self.assertEqual(e.exception.out["error"], code)

    def add(self, **k):
        return p.app_action("/api/apps", {**self.one, **k})["id"]

    def test_addresses(self):
        for x, y in (("films.lan:8080", "http://films.lan:8080"), (" https://a ", "https://a"), ("http://[fd00::1]:80/", "http://[fd00::1]:80/")):
            self.assertEqual(p.clean_url(x), y)
        for x in (None, "", "javascript:alert(1)", "javascript://a", "ftp://a", "http://", "http://me:secret@a", "http://a:99999", "http://a b", 'http://a"onclick=', "http://a/<b>", "http://" + "a" * 500):
            self.refused("appurl", p.clean_url, x)

    def test_service(self):
        d = {"name": "Panel", "url": "https://panel.example.com", "more": ["http://10.0.0.5:8443"], "vmid": 1, "service": "panel@1"}
        i = p.app_action("/api/apps", d)["id"]
        a = p.apps["apps"][0]
        self.assertEqual((a["service"], a["container"], a["port"], a["more"]), ("panel@1", None, None, ["http://10.0.0.5:8443"]))
        self.refused("appdup", p.app_action, "/api/apps", d)
        p.app_action("/api/apps", {**d, "vmid": 2})
        self.add(container="panel", port=1)
        self.assertIn(("service", "panel@1"), p.in_settings(1))   # so its state is read even when the card hides it
        self.assertEqual(p.clean_apps(p.apps), p.apps)
        for bad in ({"service": "a b"}, {"service": 3}, {"vmid": None}, {"container": "x", "port": 1}):
            self.refused("app", p.app_action, "/api/apps", {**d, **bad})
        p.app_action("/api/apps", {"id": i, "name": "Mine"})
        self.assertEqual(p.apps["apps"][0]["service"], "panel@1")

    def test_names_from_the_proxy(self):
        conf = r"""
        # server { server_name no.example.com; }
        http { log_format x '{"a": "$b;"}'; upstream app { server 127.0.0.1:9000; }
        server { listen 80 default_server; listen [::]:80; return 301 https://a.example.com/; }
        server { listen 443 ssl; server_name panel.example.com *.x.example.com _; set $up 127.0.0.1:8080;
          location / { proxy_pass http://$up; } location ~ ^/x(/|$) { proxy_pass http://127.0.0.1:7000; } }
        server { listen 8443 ssl; listen 8081; server_name panel.example.com; location / { proxy_pass http://localhost:3000/; } location /live/ { proxy_pass http://app; } }
        server { listen 127.0.0.1:81; server_name in.example.com; location / { proxy_pass http://10.0.0.9:3000; } } }"""
        sites = p.proxy_sites(conf)
        row = lambda n, scope="local": {"host": n, "port": n, "scope": scope, "ip": "127.0.0.1" if scope == "local" else None, "kind": "http"}
        see = lambda *a: p.proxied(sites, row(*a), "10.0.0.5")
        self.assertEqual(see(8080), ["https://panel.example.com:443"])
        self.assertEqual(see(3000), ["https://panel.example.com:8443"])   # not the one of another machine, on the same port
        self.assertEqual(see(9000), ["https://panel.example.com:8443/live/"])
        self.assertEqual(see(443, "lan"), ["https://panel.example.com:443"])
        self.assertEqual(see(8081, "lan"), ["http://panel.example.com:8081"])
        self.assertEqual(see(5000), [])
        self.assertEqual(p.proxy_sites(""), [])
        self.assertEqual(p.proxy_sites('server { listen "443'), [{"names": [], "listen": [(80, False)], "to": []}])

    def test_ports_of_a_service(self):
        out = "C|true|host|null|null|null|||\nP|95\nS|tcp LISTEN 0 5 127.0.0.1:8080 0.0.0.0:* users:((\"python3\",pid=95,fd=3))\nS|tcp LISTEN 0 5 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=9,fd=3))\nA|10.0.0.5\n"
        on, rows, addr, names = p.port_rows(out)
        self.assertEqual((on, [(r["host"], r["scope"]) for r in rows], addr, names), (True, [(8080, "local")], "10.0.0.5", []))
        with mock.patch.object(p, "inner", {1: {"items": [{"kind": "service", "name": "panel"}]}}):
            self.refused("nocontainer", p.container_ports, 1, "panel")
            self.refused("noservice", p.container_ports, 1, "other", "service")

    def test_address_alone(self):
        i = p.app_action("/api/apps", {"name": "Router", "url": "https://router.example.com"})["id"]
        p.app_action("/api/apps", {"name": "Router", "url": "https://router.example.com"})   # two of them don't clash
        a = p.apps["apps"][0]
        self.assertEqual((a["id"], a["vmid"], a["container"], a["port"]), (i, None, None, None))
        self.assertEqual(p.clean_apps(p.apps), p.apps)   # comes back whole from a settings file
        self.refused("app", p.app_action, "/api/apps", {"name": "x", "url": "http://a", "group": "g-none"})
        self.refused("app", p.app_action, "/api/apps", {"name": "x", "url": "http://a", "container": "films"})
        self.refused("appurl", p.app_action, "/api/apps", {"name": "x"})

    def test_more_addresses(self):
        i = self.add(more=["films.lan:80", "https://films.example.com/x?a=1#b", "http://films.lan:80"])   # the main one and a repeated one drop out
        self.assertEqual(p.apps["apps"][0]["more"], ["http://films.lan:80"])
        p.app_action("/api/apps", {"id": i, "name": "Movies"})
        self.assertEqual(p.apps["apps"][0]["more"], ["http://films.lan:80"])
        self.refused("appurl", p.app_action, "/api/apps", {"id": i, "more": ["javascript:alert(1)"]})
        self.refused("app", p.app_action, "/api/apps", {"id": i, "more": ["http://a%d" % n for n in range(10)]})
        self.refused("app", p.app_action, "/api/apps", {"id": i, "more": "http://a"})
        old = {k: v for k, v in p.apps["apps"][0].items() if k != "more"}   # a settings file from before
        self.assertEqual(p.clean_app(old, old["id"], {})["more"], [])

    def test_add_edit_remove(self):
        i = self.add()
        self.assertEqual(p.apps["apps"][0]["name"], "Films")
        self.refused("appdup", p.app_action, "/api/apps", self.one)
        p.app_action("/api/apps", {"id": i, "name": "Movies"})
        self.assertEqual((p.apps["apps"][0]["name"], p.apps["apps"][0]["url"]), ("Movies", self.one["url"]))
        p.app_action("/api/apps/apagar", {"id": i})
        self.assertEqual(p.apps["apps"], [])
        self.refused("noapp", p.app_action, "/api/apps/apagar", {})

    def test_bad_values(self):
        for k in ({"name": " "}, {"name": 1}, {"port": 0}, {"port": True}, {"port": "80"}, {"vmid": None}, {"container": "a;b"}, {"group": "g-nothing"}, {"group": []}):
            with self.assertRaises((p.Refuse, TypeError)):
                self.add(**k)

    def test_groups_and_order(self):
        g, h = (p.app_action("/api/apps/grupo", {"name": n})["id"] for n in "gh")
        a, b, c = self.add(), self.add(port=81), self.add(port=82, group=g)
        p.app_action("/api/apps/ordem", {"layout": [[h, [b]], [g, []], ["g-other", [a]], [None, [c, "a-x"]]]})
        self.assertEqual([x["id"] for x in p.apps["groups"]], [h, g])
        self.assertEqual([(x["id"], x["group"]) for x in p.apps["apps"]], [(b, h), (c, None), (a, None)])
        p.app_action("/api/apps/grupo/apagar", {"id": h})
        self.assertEqual([x["group"] for x in p.apps["apps"]], [None] * 3)
        for bad in (None, [[g]], [[1, []]], [[None, [1]]]):
            self.refused("invalid", p.app_action, "/api/apps/ordem", {"layout": bad})

    def test_settings_file(self):
        self.add(group=p.app_action("/api/apps/grupo", {"name": "g"})["id"])
        self.assertEqual(p.clean_apps(json.loads(json.dumps(p.apps))), p.apps)
        for bad in ({}, {"groups": [], "apps": [{}]}, {"groups": [], "apps": p.apps["apps"]}, {"groups": [{"id": "x", "name": "a"}], "apps": []}):
            self.refused("setfile", p.clean_apps, bad)


class DiskUse(unittest.TestCase):
    D = [{"id": "sata0", "size": 100, "vol": "a:x"}, {"id": "sata1", "size": 50, "vol": "a:y"}]

    def fs(self, name, used, total, *disks):
        return {"name": name, "mountpoint": name, "used-bytes": used, "total-bytes": total, "disk": list(disks)}

    def rows(self, disks, fs, wrote=()):
        return [(d["id"], d["used"], d["total"], d["how"], d["at"]) for d in p.disk_use(disks, fs, dict(wrote))]

    def test_every_disk_shows(self):
        sata = lambda n: {"bus-type": "sata", "bus": n, "target": 0, "unit": 0}
        c, d = self.fs("C:", 30, 90, sata(0)), self.fs("D:", 5, 50, sata(1))
        self.assertEqual(self.rows(self.D, [c, d, {"name": "EFI", "mountpoint": "EFI", "disk": [sata(0)]}]), [("sata0", 30, 90, "guest", ["C:"]), ("sata1", 5, 50, "guest", ["D:"])])
        self.assertEqual(self.rows(self.D, [c], {"a:y": 7}), [("sata0", 30, 90, "guest", ["C:"]), ("sata1", 7, 50, "written", [])])
        self.assertEqual(self.rows(self.D, None), [("sata0", None, 100, None, []), ("sata1", None, 50, None, [])])

    def test_doubt_is_not_shown_as_use(self):
        a, b = ({"bus-type": "sata", "unit": n} for n in (0, 1))
        self.assertEqual([x[3] for x in self.rows(self.D, [self.fs("/", 9, 120, a, b)])], [None, None])   # spans both
        self.assertEqual([x[3] for x in self.rows(self.D, [self.fs("/", 9, 90, b)])], [None, None])       # bigger than the disk

    def test_place(self):
        for x, want in (({"serial": "0QEMU_QEMU_HARDDISK_drive-scsi3"}, "scsi3"), ({"bus-type": "scsi", "unit": 2}, "scsi2"), ({"bus-type": "ide", "bus": 1, "unit": 1}, "ide3"),
                        ({"bus-type": "virtio", "pci-controller": {"slot": 11}}, "virtio1"), ({"bus-type": "nvme"}, None)):
            self.assertEqual(p.disk_place(x), want)

    def test_only_disk_needs_no_match(self):
        self.assertEqual(self.rows(self.D[:1], [self.fs("/", 9, 90, {"bus-type": "nvme"})])[0][3], "guest")


class Ports(unittest.TestCase):
    def line(self, k="C", on="true", mode="web_default", exposed="null", bound="{}", own="{}", ip="172.18.0.2 "):
        return f"{k}|{on}|{mode}|{exposed}|{bound}|{own}|{ip}|proj|svc\n"

    def rows(self, text):
        return [(r["port"], r["proto"], r["host"], r["ip"], r["scope"]) for r in p.port_rows(text)[1]]

    def test_where_each_port_opens(self):
        own = json.dumps({"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}, {"HostIp": "::", "HostPort": "8080"}], "81/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8081"}],
                          "82/udp": [{"HostIp": "10.0.0.5", "HostPort": "82"}], "5432/tcp": None})
        self.assertEqual(self.rows(self.line(exposed='{"5432/tcp":{}}', own=own)),
                         [(82, "udp", 82, "10.0.0.5", "lan"), (80, "tcp", 8080, None, "lan"), (81, "tcp", 8081, "127.0.0.1", "local"), (5432, "tcp", None, "172.18.0.2", "inside")])

    def test_stopped_container_shows_what_is_set(self):
        on, rows, addr, names = p.port_rows(self.line(on="false", bound='{"80/tcp":[{"HostIp":"","HostPort":"8080"}]}', ip="invalid IP ") + "A|10.0.0.5\n")
        self.assertEqual((on, rows[0]["host"], addr, names), (False, 8080, "10.0.0.5", ["proj", "svc"]))

    def test_host_network(self):
        t = self.line(mode="host", exposed='{"80/tcp":{}}', ip="") + "P|77\n" + 'S|tcp LISTEN 0 128 *:8123 *:* users:(("py",pid=77,fd=3))\nS|tcp LISTEN 0 1 127.0.0.1:9000 0.0.0.0:* users:(("py",pid=77,fd=4))\nS|tcp LISTEN 0 1 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=7,fd=4))\n'
        self.assertEqual(self.rows(t), [(8123, "tcp", 8123, None, "lan"), (9000, "tcp", 9000, "127.0.0.1", "local")])

    def test_shared_network(self):
        t = self.line(mode="container:abc", ip="") + self.line("N", own='{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}]}')
        self.assertEqual(self.rows(t), [(80, "tcp", 8080, None, "lan")])

    def test_http_is_told_apart(self):
        import http.server, socketserver
        class Quiet(http.server.BaseHTTPRequestHandler):
            log_message = lambda *a: None
            def do_GET(self):
                self.send_response(204)
                self.end_headers()
        class Banner(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.sendall(b"SSH-2.0-x\r\n")
        for h, want in ((Quiet, "http"), (Banner, "other")):
            with http.server.ThreadingHTTPServer(("127.0.0.1", 0), h) as s:
                REAL_THREAD(target=s.serve_forever, daemon=True).start()
                self.assertEqual(p.web_kind("127.0.0.1", s.server_address[1]), want)
                s.shutdown()
        self.assertEqual(p.web_kind("127.0.0.1", s.server_address[1]), "closed")
        with tempfile.TemporaryDirectory() as d:
            if subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=x", "-keyout", d + "/k", "-out", d + "/c"], capture_output=True).returncode:
                self.skipTest("openssl")
            c = p.ssl.SSLContext(p.ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(d + "/c", d + "/k")
            with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet) as s:
                s.socket = c.wrap_socket(s.socket, server_side=True)
                REAL_THREAD(target=s.serve_forever, daemon=True).start()
                self.assertEqual(p.web_kind("127.0.0.1", s.server_address[1]), "https")
                s.shutdown()

    def test_port_of_the_proxy(self):
        x = {"port": 80, "host": None, "ip": "172.18.0.2", "scope": "inside"}
        sights = {8089: ["302", "/login", ""], 8090: ["302", "/other", ""], 80: None}
        def look(own, ports, **k):
            with mock.patch.object(p, "look_inside", lambda *a: own), mock.patch.object(p, "is_vm", lambda v: False), \
                    mock.patch.object(p, "web_sight", lambda ip, port, name: sights[port]), mock.patch.object(p, "web_kind", lambda *a, **k: "https"):
                return p.proxy_port(1, {**x, **k}, "films.home.example", "10.0.0.5", ports)
        self.assertEqual(look(["302", "/login", ""], [8089, 8090]), "https://films.home.example:8089")
        self.assertEqual(look(["200", "", "Films"], [8089, 8090], port=8090), "https://films.home.example:8090")   # same number
        self.assertIsNone(look(["200", "", "Films"], [8089, 8090]))
        self.assertIsNone(look(None, [8089]))

    def test_names_come_from_the_machine(self):
        dns = {"10.0.0.5": {"box.home.example"}, "box.home.example": {"10.0.0.5"}, "films.home.example": {"10.0.0.5"}, "proj.home.example": {"10.0.0.5"}}
        def kind(ip, port, name, seen):
            seen[:] = ["films" if name.startswith("films") else "default"]
            return "https" if port == 443 else "other"
        with mock.patch.object(p, "ask_dns", lambda v, l: {n: dns.get(n, set()) for n in l}), mock.patch.object(p, "web_kind", kind):
            self.assertEqual(p.web_names(1, ["films", "proj", "none"], ["10.0.0.5"]), ("box.home.example", ["films.home.example", "proj.home.example"], ["https://films.home.example:443"]))


class Updates(Base):
    OUT = """Remv old-lib [1.0]
Inst new-kernel (7.0-2 Proxmox:stable [amd64])
Inst pve-kernel [7.0-1] (7.0-2 Proxmox:stable [amd64]) []
Conf new-kernel (7.0-2 Proxmox:stable [amd64])
"""

    def setUp(self):
        super().setUp()
        self.out, self.ran, self.tmp = self.OUT, [], tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        def run(cmd, **k):
            self.ran.append(cmd)
            return p.subprocess.CompletedProcess(cmd, 0, self.out if "-s" in cmd else "", "")
        d = Path(self.tmp.name)
        for m in (mock.patch.object(p.subprocess, "run", run), mock.patch.object(p, "unit_on", lambda u: False), mock.patch.object(p, "APT_LOG", d / "log"), mock.patch.object(p, "APT_DONE", d / "end"),
                  mock.patch.dict(p.apt, list=[{"name": "pve-kernel", "old": "7.0-1", "new": "7.0-2"}, {"name": "new-kernel", "old": None, "new": "7.0-2"}], job=None, busy=False)):
            m.start()
            self.addCleanup(m.stop)

    def test_plan_shows_what_comes_and_goes(self):
        self.assertEqual(p.apt_plan(), {"install": [{"name": "new-kernel", "old": None, "new": "7.0-2"}, {"name": "pve-kernel", "old": "7.0-1", "new": "7.0-2"}], "remove": ["old-lib"]})
        self.assertIn("full-upgrade", self.ran[-1])
        p.apt_plan("pve-kernel")
        self.assertEqual(self.ran[-1][-3:], ["install", "--only-upgrade", "pve-kernel"])

    def test_only_packages_on_the_list(self):
        for name in ("bash", "new-kernel", "-o=x", ""):
            self.refused("aptgone", p.apt_plan, name)
        self.assertEqual(self.ran, [])

    def test_never_removes_proxmox(self):
        self.out = "Remv proxmox-ve [9.0]\n" + self.OUT
        self.refused("aptcore", p.apt_plan)

    def test_installs_only_what_was_accepted(self):
        plan = p.apt_plan()
        self.refused("aptchanged", p.apt_install, None, {**plan, "remove": []})
        self.assertFalse(any(c[0] == "systemd-run" for c in self.ran))
        p.apt_install(None, plan)
        self.assertEqual((self.ran[-1][0], self.ran[-1][-1]), ("systemd-run", "full-upgrade"))
        self.refused("aptbusy", p.apt_install, None, plan)

    def test_end_of_the_installation(self):
        p.apt["job"] = {"on": True, "name": None, "start": 1, "end": None, "code": None}
        p.APT_DONE.write_text("100\n")
        p.read_apt_job()
        self.assertEqual((p.apt["job"]["on"], p.apt["job"]["code"]), (False, 100))


class RoomToUpdate(Base):
    """A small container gets more RAM only while it updates."""
    M = 1 << 20

    def setUp(self):
        super().setUp()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        self.put(max=256 * self.M, high=254 * self.M, current=230 * self.M)
        for m in (mock.patch.multiple(p, ROOM_FILE=self.dir / "room.json", UPDATES_FILE=self.dir / "u.json", room={}, updates_set={"free": 512}, ct_group=lambda i: self.dir, is_vm=lambda i: i == 9,
                                      ct_memory=lambda i: (40 * self.M, 0), host_free=lambda: 8 << 30),):
            m.start()
            self.addCleanup(m.stop)

    def put(self, **k):
        for n, v in k.items():
            (self.dir / f"memory.{n}").write_text(f"{v}\n")

    def get(self):
        return [(self.dir / f"memory.{n}").read_text().strip() for n in ("max", "high")]

    def test_up_and_back(self):
        p.make_room(1)
        self.assertEqual(self.get(), [str(552 * self.M), "max"])   # 40 in use + 512 free
        self.assertIn("1", json.loads(p.ROOM_FILE.read_text()))
        p.give_back(1)
        self.assertEqual((self.get(), p.room, json.loads(p.ROOM_FILE.read_text())), ([str(256 * self.M), str(254 * self.M)], {}, {}))
        self.assertEqual((self.dir / "memory.reclaim").read_text(), f"{230 * self.M - 256 * self.M * 8 // 10} swappiness=0")

    def test_left_alone(self):
        was = self.get()
        for i in (9, p.EXT + 1):   # a VM and a remote machine
            p.make_room(i)
        with mock.patch.dict(p.updates_set, free=0):
            p.make_room(1)
        with mock.patch.dict(p.updates_set, free=200):
            p.make_room(1)   # 216 MB are free already
        with mock.patch.object(p, "host_free", lambda: 1 << 30), self.assertRaises(p.Refuse) as e:
            p.make_room(1)
        self.assertEqual((e.exception.out["error"], self.get(), p.room), ("aptram", was, {}))

    def test_a_limit_changed_meanwhile_stays(self):
        p.make_room(1)
        self.put(max=1024 * self.M, high=1000 * self.M)
        p.give_back(1)
        self.assertEqual((self.get()[0], p.room), (str(1024 * self.M), {}))

    def test_setting(self):
        self.assertEqual(p.save_updates({"free": 300}), {"free": 300})
        for bad in ({}, {"free": -1}, {"free": True}, {"free": "512"}, {"free": 9000}):
            with self.assertRaises(p.Refuse):
                p.save_updates(bad)


class GuestUpdates(Base):
    """Os scripts rodam de verdade num sh, com um apt-get de mentira."""
    SIM = "Remv old-lib [1.0]\nInst libssl [3.0-1] (3.0-2 Debian-Security:13/stable-security [amd64])\nInst extra (1.2 Example [all])\nConf libssl (3.0-2)\n"

    def setUp(self):
        super().setUp()
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        (self.d / "sim").write_text(self.SIM)
        self.tool("apt-get", f"""echo "$*" >>{self.d}/calls
case "$*" in *update*) [ ! -f {self.d}/bad ] || {{ echo "E: no route" >&2; exit 100; }};; *-s*) cat {self.d}/sim;; changelog*|*changelog*) echo "fixed: $3";;
*) echo "Unpacking"; [ ! -f {self.d}/slow ] || sleep 2; exit $(cat {self.d}/code 2>/dev/null || echo 0);; esac""")
        self.tool("apt-cache", r"""printf 'Package: libssl\nVersion: 3.0-2\nInstalled-Size: 10\nSection: libs\nHomepage: https://example.com\nSize: 2048\nDescription-en: TLS library\n First line\n .\n second line.\n\n'""")
        self.tool("id", "echo 0")
        self.tool("stat", "echo 1700000000")
        self.has_apt = True
        def run(i, sh, c, *a, timeout=0):
            a = [x.replace("/run/proxmox-dashboard-apt", str(self.d / "job")).replace("/run/systemd/system", "/nope").replace("[ -f /var/lib/dpkg/status ]", "true" if self.has_apt else "false") for x in a]
            return subprocess.run([sh, c, *a], env={"PATH": f"{self.d}:/usr/bin:/bin"}, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        for m in (mock.patch.object(p, "run", run), mock.patch.object(p, "GAPT_FILE", self.d / "seen"), mock.patch.object(p, "follow", lambda i: None), mock.patch.object(p, "is_vm", lambda i: False),
                  mock.patch.object(p, "apt_machines", lambda: [7]), mock.patch.dict(p.gapt, clear=True), mock.patch.dict(p.gapt_next, clear=True), mock.patch.dict(p.gapt_checked, clear=True), mock.patch.dict(p.gapt_log, clear=True)):
            m.start()
            self.addCleanup(m.stop)

    def tool(self, name, text):
        f = self.d / name
        f.write_text("#!/bin/sh\n" + text + "\n")
        f.chmod(0o755)

    def used(self):
        f = self.d / "calls"
        return f.read_text() if f.exists() else ""

    def test_reads_without_searching(self):
        p.scan_guest(7, False)
        a = p.gapt[7]
        self.assertEqual([(x["name"], x["old"], x["new"], x["origin"]) for x in a["list"]], [("libssl", "3.0-1", "3.0-2", "Debian-Security"), ("extra", None, "1.2", "Example")])
        x = a["list"][0]
        self.assertEqual((x["title"], x["text"], x["size"], x["disk"]), ("TLS library", "First line second line.", 2048, 10240))
        self.assertEqual((a["error"], a["busy"], a["checked"]), (None, False, 1700000000))
        self.assertNotIn("update", self.used().replace("upgrade", ""))

    def test_search_and_its_failure(self):
        p.scan_guest(7, True)
        self.assertGreater(p.gapt[7]["checked"], 1700000000)
        self.assertEqual(json.loads((self.d / "seen").read_text())["7"], p.gapt[7]["checked"])
        (self.d / "bad").touch()
        p.scan_guest(7, True)
        self.assertIn("no route", p.gapt[7]["error"])
        self.assertEqual(len(p.gapt[7]["list"]), 2)
        p.scan_guest(7, False)
        self.assertIn("no route", p.gapt[7]["error"])   # reler não esconde a falha da busca

    def test_machine_without_apt(self):
        self.has_apt = False
        p.scan_guest(7, True)
        self.assertEqual((p.gapt, self.used()), ({}, ""))
        self.assertGreater(p.gapt_next[7], p.time.time() + 3600)
        self.refused("noapt", p.guest_apt_page, 7)
        self.refused("noapt", p.guest_apt_action, "/plano", {}, 7)

    def test_only_what_is_listed_and_accepted(self):
        p.scan_guest(7, False)
        for name in ("bash", "extra", "-o=x", ""):
            self.refused("aptgone", p.guest_apt_plan, 7, name)
        plan = p.guest_apt_plan(7)
        self.assertEqual(plan, {"install": [{"name": "libssl", "old": "3.0-1", "new": "3.0-2"}, {"name": "extra", "old": None, "new": "1.2"}], "remove": ["old-lib"]})
        self.refused("aptchanged", p.guest_apt_action, "/instalar", {"name": None, "plan": {**plan, "remove": []}}, 7)
        self.assertFalse((self.d / "job").exists())
        self.assertIn("fixed", p.guest_apt_action("/novidades", {"name": "libssl"}, 7)["text"])

    def install(self, name=None):
        p.scan_guest(7, False)
        p.guest_apt_action("/instalar", {"name": name, "plan": p.guest_apt_plan(7, name)}, 7)

    def finished(self):
        for _ in range(50):
            j = p.read_guest_job(7)
            if not j["on"]:
                return j
            p.time.sleep(.1)

    def test_installs_one_and_all(self):
        self.install("libssl")
        self.assertEqual({k: self.finished()[k] for k in ("on", "name", "code")}, {"on": False, "name": "libssl", "code": 0})
        self.assertIn("--force-confold install --only-upgrade libssl", self.used())
        self.assertIn("Unpacking", p.gapt_log[7])
        p.gapt[7]["job"] = None
        (self.d / "code").write_text("100")
        self.install()
        self.assertEqual((self.finished()["code"], self.used().splitlines()[-1].split()[-1]), (100, "full-upgrade"))

    def test_one_installation_at_a_time(self):
        (self.d / "slow").touch()
        self.install()
        self.refused("aptbusy", p.guest_apt_action, "/instalar", {"plan": None}, 7)
        self.assertTrue(p.read_guest_job(7)["on"])
        p.gapt[7]["job"] = None                         # o painel reiniciou: a máquina ainda sabe
        self.refused("aptbusy", p.guest_apt_action, "/instalar", {"plan": p.guest_apt_plan(7)}, 7)
        self.finished()

    def test_restart_needed(self):
        self.assertIsNone(p.restart_need("Inst x\n", None))
        self.assertEqual(p.restart_need("ASKED\nOLD|cron\nOLD|sshd\n", None), {"asked": True, "old": ["cron", "sshd"]})
        self.assertEqual(p.restart_need("", "7.1"), {"asked": False, "old": []})
        p.scan_guest(7, False)
        self.assertFalse(p.guest_updates(7)["restart"])
        real, self.tool_out = p.in_apt, None
        with mock.patch.object(p, "in_apt", lambda *a, **k: subprocess.CompletedProcess(a, 0, real(*a, **k).stdout.replace("DETAILS", "OLD|cron\nDETAILS"), "")):
            p.scan_guest(7, False)
        self.assertEqual((p.gapt[7]["restart"]["old"], len(p.gapt[7]["list"]), p.gapt[7]["list"][0]["title"]), (["cron"], 2, "TLS library"))

    def test_only_remote_machines_restart_from_here(self):
        p.scan_guest(7, False)
        self.refused("invalid", p.guest_apt_action, "/reiniciar", {}, 7)
        ran = []
        with mock.patch.dict(p.servers, {7: {}}), mock.patch.object(p, "in_apt", lambda i, c, *a, **k: ran.append(c) or subprocess.CompletedProcess(c, 0, "", "")):
            p.guest_apt_action("/reiniciar", {}, 7)
            p.gapt[7]["job"] = {"on": True}
            self.refused("aptbusy", p.guest_apt_action, "/reiniciar", {}, 7)
        self.assertEqual(ran, [p.APT_REBOOT])

    def test_needs_the_same_right_as_a_terminal(self):
        with mock.patch.object(p, "may", lambda u: {**dict.fromkeys(p.EXTRA, True), "inside": False}):
            self.refused("forbidden", p.apt_page, "u", 7)
            self.refused("forbidden", p.apt_action, "/buscar", {"id": 7}, "u")


class Drives(Base):
    USB = {"name": "sdb", "kname": "sdb", "path": "/dev/sdb", "size": 1000, "type": "disk", "tran": "usb", "model": "Some_Disk", "serial": "1", "uuid": None, "mountpoints": [None], "maj:min": "8:16", "disc-max": 0,
           "children": [{"name": "sdb1", "kname": "sdb1", "path": "/dev/sdb1", "size": 900, "type": "part", "fstype": "zfs_member", "uuid": "77", "mountpoints": [None], "maj:min": "8:17"}]}

    def setUp(self):
        super().setUp()
        self.pools, self.mounts, self.users = {"vault": ["/dev/sdb1"]}, [("vault/a", "/vault/a")], ([], [])
        for n, v in {"physical": lambda: [self.USB], "open_pools": lambda: self.pools, "volume_groups": lambda: {}, "host_mounts": lambda: self.mounts,
                     "drive_users": lambda d, c: self.users, "storages_on": lambda c: ["vault"], "drive_job": lambda *a: self.calls.append(a)}.items():
            m = mock.patch.object(p, n, v)
            m.start()
            self.addCleanup(m.stop)
        self.id = p.drive_id(self.USB)

    def test_free_drive_can_go(self):
        p.eject(self.id)
        self.assertEqual(self.calls[0][:3], (self.id, "eject", "Some Disk"))

    def test_name_shows_the_label(self):
        self.assertEqual(p.drive_name(self.USB), "Some Disk")
        part = self.USB["children"][0]
        self.assertEqual(p.drive_name({**self.USB, "children": [{**part, "label": "MY FILES"}, {**part, "label": "MY FILES"}, {**part, "label": "other"}]}), "Some Disk (MY FILES, other)")

    def test_space_reads_an_unmounted_drive_once(self):
        d, calls = {**self.USB, "children": [{**self.USB["children"][0], "fstype": "vfat", "label": "X", "mountpoints": [None]}]}, []
        def prop(*cmd):
            calls.append(cmd)
            return "Used Avail\n30 70"
        with mock.patch.object(p, "prop", prop), mock.patch.dict(p.space_seen, clear=True):
            self.assertIsNone(p.drive_space(d))
            self.assertEqual([p.watch_space(d) for _ in range(4)], [None, {"used": 30, "total": 100}, {"used": 30, "total": 100}, {"used": 30, "total": 100}])
            self.assertEqual((len(calls), calls[0][0]), (1, "unshare"))
            self.assertIn("ro", calls[0])
            d["children"][0]["mountpoints"] = ["/mnt/x"]
            p.watch_space(d)
            self.assertEqual(calls[-1], ("df", "-B1", "--output=used,avail", "/mnt/x"))
        with mock.patch.object(p, "prop", lambda *a: ""):   # a reading that fails is no chart, not an empty drive
            self.assertIsNone(p.drive_space(d, look=True))

    def test_a_drive_in_use_is_not_opened_to_read(self):
        d = {**self.USB, "children": [{**self.USB["children"][0], "fstype": "ext4", "mountpoints": [None]}]}
        self.users = ([1], [])
        with mock.patch.object(p, "drive_space", lambda d, look=False: self.fail("opened") if look else None), mock.patch.dict(p.space_seen, clear=True):
            self.assertEqual([p.watch_space(d) for _ in range(3)], [None] * 3)

    def test_an_ejected_drive_leaves_the_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            port, names = Path(tmp) / "1-9", lambda: [x["id"] for x in p.drives["gone"]]
            port.mkdir()
            (port / "devnum").write_text("7")
            (port / "serial").write_text("ABC")
            with mock.patch.object(p, "USB_DEVICES", Path(tmp)), mock.patch.object(p, "HIDDEN_FILE", Path(tmp) / "h"), mock.patch.object(p, "physical", lambda: []):
                rec = {"name": "x", "size": 1, "at": 1}
                for r in ({**rec, "port": ["1-9", 7]}, {**rec, "serial": "ABC"}):
                    with mock.patch.object(p, "read_ejected", lambda: {"a": r}):
                        p.write_private(p.HIDDEN_FILE, {})
                        p.read_drives()
                        self.assertEqual(names(), ["a"])          # ejected, still in the port
                        p.hide_drive("a")
                        self.assertEqual(names(), [])             # taken off the list
                        self.refused("drivegone", p.hide_drive, "b")
                with mock.patch.object(p, "read_ejected", lambda: {"a": {**rec, "port": ["1-9", 6]}}):
                    p.write_private(p.HIDDEN_FILE, {})
                    p.read_drives()
                    self.assertEqual(names(), [])                 # unplugged, and something else came to the port
                with mock.patch.object(p, "read_ejected", lambda: {self.id: {**rec, "port": ["1-9", 7]}}), mock.patch.object(p, "physical", lambda: [self.USB]), mock.patch.object(p, "usb_port", lambda d: ["1-9", 8]):
                    p.write_private(p.HIDDEN_FILE, {self.id: ["1-9", 7]})
                    p.read_drives()
                    self.assertEqual(names(), [self.id])          # plugged in again: back on the list

    def test_only_usb(self):
        with mock.patch.dict(self.USB, tran="sata"):
            self.refused("drivenousb", p.eject, self.id)
        self.refused("drivegone", p.eject, "other")

    def test_system_and_shared_pools_stay(self):
        self.mounts = [("vault/root", "/")]
        self.refused("drivesystem", p.eject, self.id)
        self.mounts, self.pools = [], {"vault": ["/dev/sdb1", "/dev/sda1"]}
        self.refused("driveshared", p.eject, self.id)

    def test_a_pool_with_a_similar_name_is_not_mine(self):
        self.mounts = [("vault2/a", "/")]
        self.assertIsNone(p.contents(self.USB, self.pools, {}, self.mounts)["why"])

    def test_machines_are_never_stopped(self):
        self.users = ([1], [])
        self.refused("driveguests", p.eject, self.id)

    def test_host_programs_are_never_stopped(self):
        self.users = ([], [{"pid": 9, "start": 1, "name": "rsync", "cmd": "rsync a b", "unit": None}])
        self.refused("driveprocs", p.eject, self.id)

    def test_ends_only_a_program_on_the_drive(self):
        a, b = (p.subprocess.Popen(["sleep", "60"]) for _ in "ab")
        stubborn = p.subprocess.Popen(["sh", "-c", "trap '' TERM; echo ok; while :; do sleep 1; done"], stdout=p.subprocess.PIPE)
        stubborn.stdout.readline()
        try:
            self.users = ([], [p.host_proc(x.pid, "0::/system.slice/x.service\n") for x in (a, stubborn)])
            self.assertEqual((self.users[1][0]["name"], self.users[1][0]["unit"]), ("sleep", "x.service"))
            self.assertTrue(p.end_proc(self.id, b.pid, p.born(b.pid), True))        # does not use the drive: left alone
            self.assertTrue(p.end_proc(self.id, a.pid, p.born(a.pid) + 1, True))    # same number, another program
            self.assertEqual((a.poll(), b.poll()), (None, None))
            self.assertTrue(p.end_proc(self.id, a.pid, p.born(a.pid), False))
            self.assertEqual(a.wait(2), -15)
            self.assertFalse(p.end_proc(self.id, stubborn.pid, p.born(stubborn.pid), False))
            self.assertTrue(p.end_proc(self.id, stubborn.pid, p.born(stubborn.pid), True))
            for bad in (("1", 1, False), (1, None, False), (True, 1, False), (1, 1, 1)):
                self.refused("invalid", p.end_proc, self.id, *bad)
        finally:
            for x in (a, b, stubborn):
                x.kill()
                x.wait()
            stubborn.stdout.close()

    def test_failure_puts_everything_back(self):
        p.eject(self.id)
        work, done = self.calls[0][3], []
        with mock.patch.object(p, "describe", lambda d, c: {"storages": ["vault"], "pools": []}), mock.patch.object(p, "as_root", lambda *a, **k: done.append((a[1], k))), \
                mock.patch.object(p, "close_pool", side_effect=RuntimeError("busy")), mock.patch.object(p, "reopen", lambda r: done.append("reopen")), mock.patch.object(p, "detach", lambda k: done.append("detach")):
            with self.assertRaises(RuntimeError):
                work({})
        self.assertEqual(done, [("/storage/vault", {"disable": 1}), "reopen"])
        self.assertEqual(p.read_ejected(), {})

    def test_same_id_when_closed(self):
        closed = {**self.USB, "children": [{**self.USB["children"][0], "children": None}]}
        opened = {**self.USB, "children": [{**self.USB["children"][0], "children": [{"name": "x", "size": 1, "type": "crypt", "uuid": "inside"}]}]}
        self.assertEqual(p.drive_id(closed), p.drive_id(opened))

    def test_trim(self):
        self.refused("notrim", p.trim_action, {"pool": "vault", "what": "auto", "on": True})
        for d in ({"pool": "nope", "what": "auto", "on": True}, {"pool": "vault", "what": "x", "on": True}, {"pool": "vault", "what": "auto", "on": 1}, {"pool": "-f", "what": "now"}):
            self.refused("invalid", p.trim_action, d)
        ran = []
        with mock.patch.dict(self.USB, {"disc-max": 4096}), mock.patch.object(p, "tool", lambda *a, **k: ran.append(a) or ""), mock.patch.object(p.Path, "exists", lambda s: True):
            p.trim_action({"pool": "vault", "what": "auto", "on": True})
            p.trim_action({"pool": "vault", "what": "month", "on": False})
        self.assertEqual(ran, [("zpool", "set", "autotrim=on", "vault"), ("zfs", "set", "org.debian:periodic-trim=disable", "vault")])

    def test_folder_that_leaves_with_the_host_does_not_hold(self):
        host = p.mount_rows("33 2 252:1 / / rw shared:1 - ext4 /dev/r rw\n312 33 0:63 / /srv/up/a rw shared:244 - zfs vault/a rw")
        mine = lambda x: x[3] == "vault/a"
        direct = p.mount_rows("10 1 252:11 / / rw shared:7 - ext4 /dev/c rw\n11 10 0:63 / /a rw shared:9 master:244 - zfs vault/a rw")
        inside = p.mount_rows("10 1 252:11 / / rw shared:7 - ext4 /dev/c rw\n11 10 252:1 /srv/up /up rw shared:8 master:1 - ext4 /dev/r rw\n12 11 0:63 / /up/a rw shared:9 master:244 - zfs vault/a rw")
        nested = p.mount_rows("20 1 0:9 / / rw - overlay o rw\n21 20 252:1 /srv/up /up rw master:8 - ext4 /dev/r rw\n22 21 0:63 / /up/a rw master:9 - zfs vault/a rw")
        private = p.mount_rows("20 1 0:9 / / rw - overlay o rw\n22 20 0:63 / /data rw - zfs vault/a rw")
        self.assertEqual(p.held_by([(1, direct), (2, inside), (2, nested), (3, inside), (3, private)], host, mine), {1, 3})
        self.assertEqual(p.held_by([(1, inside)], host[:1], mine), {1})

    def test_trim_dates(self):
        for text, want in (("sda1 ONLINE 0 0 0  (100% trimmed, completed at Mon 04 Jan 2027 12:24:01 AM -03)", (False, False)), ("sda1 ONLINE 0 0 0  (100% trimmed, completed at Mon Jan  4 00:24:01 2027)", (False, True)),
                           ("sda1 ONLINE 0 0 0  (12% trimmed, started at Mon Jan  4 00:24:01 2027)", (True, False)), ("sda1 ONLINE 0 0 0  (untrimmed)", (False, False))):
            with mock.patch.object(p, "prop", lambda *a: text):
                run, last = p.trim_state("vault")
            self.assertEqual((run, bool(last)), want)


if __name__ == "__main__":
    unittest.main()
