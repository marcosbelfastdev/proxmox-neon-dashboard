#!/usr/bin/env python3
"""Painel do Proxmox: coletor + API mínima. Roda no host (precisa de `lxc-attach`), em HTTPS na 443.

Login pelos realms que o próprio Proxmox informa (PAM, PVE, LDAP, AD, OpenID...). Só entra quem
tem permissão de administrar as VMs. Também lê e comanda servidores Docker de fora, por SSH. Config por variáveis de ambiente (ver README). Só biblioteca padrão.
"""
import calendar
import base64, fcntl, glob, gzip, hashlib, hmac, html, http.client, ipaddress, json, mimetypes, os, re, secrets, select, shlex, signal, socket, socketserver, ssl, stat, struct, subprocess, sys, termios, threading, tempfile, time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

E = os.environ
DATA = Path(E.get("DATA_DIR", "/var/lib/painel-pve"))
SESSIONS = DATA / "sessoes.json"
SETTINGS = DATA / "ajustes"   # tudo o que o usuário personaliza: é a pasta para pôr no backup
COOKIE, STATE_COOKIE, DAYS = "__Host-painel", "__Host-painel-estado", 7
MAX_FAILS, FAIL_WINDOW = 5, 300


def write_private(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


NODE = E.get("PVE_NODE") or os.uname().nodename.split(".")[0]
PVE_NAME = E.get("PVE_NAME") or NODE       # nome no certificado da API do Proxmox
TOKEN = f"PVEAPIToken={E['PVE_TOKEN_ID']}={E['PVE_TOKEN_SECRET']}"
HOST = E["HOST"].lower()                   # nome (ou IP) pelo qual o painel é aberto no navegador
BIND = (E.get("BIND", "0.0.0.0"), int(E.get("PORT", "8443")))
NETS = [ipaddress.ip_network(n.strip()) for n in E.get("ALLOWED_NETS", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8").split(",")]
CERT, CERT_KEY = E.get("TLS_CERT"), E.get("TLS_KEY")
if not CERT:   # o certificado que o próprio Proxmox usa na 8006
    CERT = next((c for c in ("/etc/pve/local/pveproxy-ssl.pem", "/etc/pve/local/pve-ssl.pem") if os.path.exists(c)), "")
    CERT_KEY = CERT[:-4] + ".key"
FRAMES = " ".join(["'self'", *E.get("FRAME_ANCESTORS", "").split()])   # páginas que podem embutir o painel
OPENID_PATH = E.get("OPENID_PATH", "/openid")   # volta do login OpenID; o endereço completo precisa estar liberado no provedor
CALLBACK = f"https://{HOST}{'' if BIND[1] == 443 else ':%d' % BIND[1]}{OPENID_PATH}"
NEEDED = {"VM.Audit", "VM.PowerMgmt", "VM.Console"}   # em /vms; Console equivale a mexer dentro da máquina
IP_TAG_PREFIX = E.get("IP_TAG_PREFIX", "")   # para quem etiqueta as máquinas com o fim do IP: "192.168." + etiqueta "1.20"


def default_nic():
    for l in Path("/proc/net/route").read_text().splitlines()[1:]:
        f = l.split()
        if f[1] == "00000000":
            return f[0]
    return ""


NIC = E.get("NIC") or default_nic()
WEB = Path(__file__).resolve().parent / "web"
LANG = WEB.parent / "lang"     # um JSON por idioma; o que faltar num idioma sai em inglês
DEFAULT_LANG = "en-US"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

BASE_SERVICES = re.compile(
    r"^(console-getty|container-getty@.*|getty@.*|serial-getty@.*|cron|dbus|dbus-broker|postfix.*|ssh|sshd|"
    r"systemd-.*|user@.*|user-runtime-dir@.*|containerd|docker|polkit|rsyslog|networking|ifupdown.*|"
    r"NetworkManager.*|wpa_supplicant|udisks2)$")

lock = threading.Lock()
state = {"node": {}, "guests": [], "storages": [], "restart": None, "error": None, "updated": 0}
units_now = {}      # vmid -> {serviço: (load, active, sub)}, todos, para as stacks
inner = {}          # vmid -> {"items","custom","error"}
vm_disk = {}        # vmid -> (usado, total) pelo guest agent
vm_fs = {}          # vmid -> sistemas de arquivos, como o guest agent os descreve
ct_mounts = {}      # vmid -> {id do disco: (usado, total)}, fora o rootfs
written = {}        # volume -> bytes gravados nele, segundo o storage
vm_swap = {}        # vmid -> (usado, total), só VM Linux com guest agent
cpu_log = deque(maxlen=150)   # [hora, uso da CPU do host de 0 a 1], a média de cada 4 s: os 10 minutos ao vivo
history = deque(maxlen=150)
wake = threading.Event()
poke = threading.Event()   # pede uma leitura do Proxmox agora, sem esperar os 4 s
IDLE_AFTER = 30            # a página aberta pede o estado a cada 4 s; sem pedido por este tempo, ninguém está olhando
READ_EVERY = 30            # de quanto em quanto tempo ler os containers e serviços de cada máquina; as ações leem na hora
viewed = time.monotonic()  # último pedido de estado; começa em agora para a primeira leitura sair ao ligar
view_lock = threading.Lock()
fresh = threading.Event()  # os CTs já foram lidos desde que a página abriu

ctx = ssl.create_default_context()
if os.path.exists("/etc/pve/pve-root-ca.pem"):
    ctx.load_verify_locations("/etc/pve/pve-root-ca.pem")   # certificado que o Proxmox gera sozinho


class PveConn(http.client.HTTPSConnection):
    """Conecta em 127.0.0.1, mas confere o certificado pelo nome do PVE."""
    def connect(self):
        http.client.HTTPConnection.connect(self)
        self.sock = ctx.wrap_socket(self.sock, server_hostname=PVE_NAME)


class Refuse(Exception):
    """Recusa com código (chave err.* dos idiomas) e os valores que entram na frase."""
    def __init__(self, code, **args):
        super().__init__(code)
        self.out = {"error": code, **args}


class PveError(Exception):
    status = 0


def pve(method, path, data=None, timeout=15, token=True):
    c = PveConn("127.0.0.1", 8006, timeout=timeout, context=ctx)   # sem o ctx, o Python monta outro a cada conexão
    try:
        h = {"Authorization": TOKEN} if token else {}
        body = None
        if method != "GET":
            body = urlencode(data or {})
            h["Content-Type"] = "application/x-www-form-urlencoded"
        c.request(method, "/api2/json" + path, body, h)
        r = c.getresponse()
        raw = r.read()
        if r.status >= 400:
            e = PveError(f"{r.status} {r.reason}")
            e.status = r.status
            raise e
        return json.loads(raw)["data"]
    finally:
        c.close()


def pvesh_error(text):
    """O motivo de um erro do pvesh, sem o resumo de uso que ele põe no fim."""
    l = [x.strip() for x in text.splitlines() if x.strip() and not re.match(r"\s*(pvesh \w+ <|400 Parameter verification failed)", x)]
    l = [x if len(x) < 160 else x[:70] + " … " + x[-70:] for x in l if not x.startswith("UPID:")]
    return "; ".join(l[-3:]) or "?"


def as_root(method, path, **opts):
    """API do Proxmox como root, pela linha de comando do host. O token do painel não pode mudar configurações nem
    reiniciar o host; quem pede precisa ter a permissão no Proxmox (`require`)."""
    r = subprocess.run(["pvesh", method, path, *(x for k, v in opts.items() for i in (v if isinstance(v, list) else [v]) for x in ("--" + k, str(i))), "--output-format", "json"],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=60)
    if r.returncode:
        raise Refuse("proxmox", detail=pvesh_error(r.stderr))
    try:
        return json.loads(r.stdout)
    except ValueError:
        return None


def refresh():
    """Espera (até 3 s) uma leitura nova do Proxmox, para a tela já mostrar o que mudou."""
    t0 = time.time()
    poke.set()
    while state["updated"] < t0 and time.time() < t0 + 3:
        time.sleep(.1)


def read_conf(kind, vmid):
    """Configuração de um CT ou VM: (em vigor, pendente)."""
    try:
        return parse_conf(Path(f"/etc/pve/{'lxc' if kind == 'lxc' else 'qemu-server'}/{vmid}.conf").read_text())
    except OSError:
        return {}, {}


def parse_conf(text):
    cur, new = {}, {}
    part = cur
    for l in text.splitlines():
        if l.startswith("["):   # as outras seções são snapshots
            part = new if l.strip().lower() in ("[pending]", "[pve:pending]") else {}
        elif m := re.match(r"([a-z][a-z0-9_]*):\s*(.*)", l):
            part.setdefault(m[1], m[2].strip())
    return cur, new


def startup(conf):
    """`startup: order=10,up=5,down=60` -> {"order": 10, "up": 5, "down": 60}"""
    v = conf.get("startup", "")
    return {"order": int(v)} if v.isdigit() else {k: int(n) for k, n in re.findall(r"\b(order|up|down)=(\d+)", v)}


def hardware(kind, vmid, on):
    """Cores e sockets em vigor (e os que só valem depois de desligar), e a posição na partida do host."""
    cur, new = read_conf(kind, vmid)
    after = {k: v for k, v in {**cur, **new}.items() if k not in re.split(r"[,;\s]+", new.get("delete", ""))}
    if not on:
        cur = after
    n = lambda c, k, d: int(c[k]) if c.get(k, "").isdigit() else d
    if kind == "lxc":
        hw = {"cores": n(after, "cores", 0)}    # 0 = sem limite; num CT a mudança vale na hora
    else:
        hw = {"cores": n(cur, "cores", 1), "sockets": n(cur, "sockets", 1)}
        later = {"cores": n(after, "cores", 1), "sockets": n(after, "sockets", 1)}
        hw["next"] = later if later != hw else None
    st = startup(after)
    return {"hw": hw, "boot": {"order": st.get("order"), "up": st.get("up"), "onboot": after.get("onboot") == "1"}}


def merged(cur, new):
    """Configuração que vale depois de desligar."""
    return {k: v for k, v in {**cur, **new}.items() if k not in re.split(r"[,;\s]+", new.get("delete", ""))}


def options(raw):
    """`virtio=AA:BB,bridge=vmbr0` -> [("virtio", "AA:BB"), ("bridge", "vmbr0")]; o que não tem `=` vem com chave vazia."""
    return [tuple(x.split("=", 1)) if "=" in x else ("", x) for x in raw.split(",") if x]


UNITS = {"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}


def net_card(key, raw):
    o = options(raw)
    d = dict(o)
    return {"id": key, "raw": raw, "name": d.get("name") or key, "bridge": d.get("bridge"), "vlan": int(d["tag"]) if d.get("tag", "").isdigit() else None,
            "firewall": d.get("firewall") == "1", "ip": d.get("ip"), "gw": d.get("gw")}


def disk_card(key, raw):
    o = options(raw)
    d = dict(o)
    vol = d.get("") or d.get("file") or d.get("volume") or ""
    m = re.fullmatch(r"([\d.]+)([KMGT]?)", d.get("size", ""))
    out = {"id": key, "at": "/" if key == "rootfs" else d.get("mp"), "size": int(float(m[1]) * UNITS[m[2]]) if m else 0}
    # uma pasta ou um dispositivo do host não está em storage nenhum
    return {**out, "path": vol} if vol.startswith("/") else {**out, "storage": vol.split(":", 1)[0], "vol": vol}


def first_notes(text):
    """Começo das notas, sem as marcas de Markdown e HTML, para caber no cartão."""
    l = [unquote(x[1:]) for x in text.split("\n[", 1)[0].splitlines() if x.startswith("#")]
    return re.sub(r"\s+", " ", " ".join(re.sub(r"<[^>]*>|[*`_]{2,}|^\s*[#>*-]+\s|`|!?\[([^\]]*)\]\([^)]*\)", r"\1", x) for x in l)).strip()[:240]


def count_snapshots(text):
    return len([x for x in re.findall(r"^\[([A-Za-z][\w-]*)\]\s*$", text, re.M) if x.lower() != "pending"])


def details(kind, vmid, on):
    """O que o cartão mostra da configuração: memória, discos, rede e notas."""
    cur, new = read_conf(kind, vmid)
    after = merged(cur, new)
    now = cur if on and kind == "qemu" else after   # num CT o que está pendente é raro e a tela edita o valor final
    mb = lambda c, k: int(m[1]) if (m := re.match(r"(?:current=)?(\d+)", c.get(k, ""))) else 512
    ram = {"memory": mb(now, "memory"), "swap": mb(now, "swap") if kind == "lxc" else None, "next": None}
    if mb(after, "memory") != ram["memory"]:
        ram["next"] = mb(after, "memory")
    nat = lambda k: (re.sub(r"\d+$", "", k) != "rootfs", re.sub(r"\d+$", "", k), int(re.search(r"\d*$", k)[0] or 0))
    disks = r"rootfs|mp\d+" if kind == "lxc" else r"(?:ide|sata|scsi|virtio)\d+"
    try:
        text = Path(f"/etc/pve/{'lxc' if kind == 'lxc' else 'qemu-server'}/{vmid}.conf").read_text()
    except OSError:
        text = ""
    return {"ram": ram, "notes": first_notes(text), "snapshots": count_snapshots(text),
            "nets": [{**net_card(k, after[k]), "later": on and cur.get(k) != after[k]} for k in sorted(after, key=nat) if re.fullmatch(r"net\d+", k)],
            "disks": [disk_card(k, after[k]) for k in sorted(after, key=nat) if re.fullmatch(disks, k) and "media=cdrom" not in after[k]],
            "unused": [{"id": k, "vol": after[k]} for k in sorted(after, key=nat) if re.fullmatch(r"unused\d+", k)]}


cards = {}   # vmid -> (texto, ligada, resultado): só interpreta de novo a configuração que mudou


def card_conf(kind, vmid, on):
    """hardware(), details() e can_hibernate() de uma máquina."""
    try:
        text = Path(f"/etc/pve/{'lxc' if kind == 'lxc' else 'qemu-server'}/{vmid}.conf").read_text()
    except OSError:
        text = ""
    old = cards.get(vmid)
    if not old or old[:2] != (text, on):
        old = cards[vmid] = (text, on, (hardware(kind, vmid, on), details(kind, vmid, on), kind == "qemu" and on and can_hibernate(vmid)))
    return old[2]


def ct_memory(vmid):
    """(RAM que não dá para liberar, swap) em uso num CT, em bytes. O cache de arquivos fica de fora."""
    d = Path(f"/sys/fs/cgroup/lxc/{vmid}")
    try:
        stat = dict(l.split() for l in (d / "memory.stat").read_text().splitlines())
        return (int((d / "memory.current").read_text()) - int(stat["file"]) + int(stat["shmem"]), int((d / "memory.swap.current").read_text()))
    except (OSError, ValueError, KeyError):
        return None, None


def bridges():
    skip = re.compile(r"fwbr\d|docker\d|br-[0-9a-f]{12}$|lxcbr|virbr|.+v\d+$")   # "vmbr0v20" é criada sozinha para a VLAN 20
    return sorted(n for n in (Path(p).parent.name for p in glob.glob("/sys/class/net/*/bridge")) if not skip.match(n))


def pct(vmid, *cmd, timeout=20):
    # lxc-attach direto: o `pct exec` faz o mesmo, mas gasta ~0,7 s de CPU por chamada (Perl)
    return subprocess.run(["lxc-attach", "-n", str(vmid), "--clear-env", "--set-var",
                           "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "--", *cmd], stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, errors="replace", timeout=timeout)


def is_vm(vmid):
    return any(g["id"] == vmid and g["type"] == "qemu" for g in state["guests"])


def vm_exec(vmid, *cmd, timeout=20):
    """Roda um comando dentro de uma VM, como root, pelo agente do QEMU. Mesma resposta do pct()."""
    r = subprocess.run(["qm", "guest", "exec", str(vmid), "--timeout", str(int(timeout)), "--", *cmd], stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, errors="replace", timeout=timeout + 15)
    try:
        d = json.loads(r.stdout[r.stdout.index("{"):])
    except ValueError:   # sem agente, ou a VM não respondeu
        return subprocess.CompletedProcess(cmd, 255, "", r.stderr.strip() or r.stdout.strip() or "QEMU guest agent")
    if not d.get("exited"):
        raise subprocess.TimeoutExpired(cmd, timeout)
    return subprocess.CompletedProcess(cmd, d.get("exitcode", 1), d.get("out-data", ""), d.get("err-data", ""))


def tag_ip(tags):
    for x in tags.split(";"):
        for ip in (x, IP_TAG_PREFIX + x):
            if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", ip):
                return ip
    return None


def cpu_temp():
    for h in glob.glob("/sys/class/hwmon/hwmon*"):
        try:
            if Path(h, "name").read_text().strip() in ("coretemp", "k10temp"):
                return int(Path(h, "temp1_input").read_text()) / 1000
        except (OSError, ValueError):
            pass
    return None


def fan():
    """Primeira ventoinha que informa a rotação máxima: [rpm, máximo]."""
    for h in glob.glob("/sys/class/hwmon/hwmon*"):
        try:
            r = [int(Path(h, f).read_text()) for f in ("fan1_input", "fan1_max")]
            if r[1] > 0:
                return r
        except (OSError, ValueError):
            pass
    return None


# Os gráficos da CPU e da rede do host podem ser desligados, cada um por si. Vale para todos os aparelhos.
WATCH_FILE = SETTINGS / "monitoramento.json"


def clean_watch(d, code="invalid", base=None):
    """Só o que veio muda; o resto fica como em `base` (ligado, sem ela)."""
    new = {k: d[k] for k in ("net", "cpu") if k in d and not isinstance(d[k], list)} if isinstance(d, dict) else {}   # lista: arquivo antigo, a CPU era por máquina
    if not new or any(type(v) is not bool for v in new.values()):
        raise Refuse(code)
    return {"net": True, "cpu": True, **(base or {}), **new}


try:
    watch = clean_watch(json.loads(WATCH_FILE.read_text()))
except FileNotFoundError:
    watch = {"net": True, "cpu": True}


def save_watch(d):
    global watch
    with lock:
        new = clean_watch(d, base=watch)
        write_private(WATCH_FILE, new)
        watch = new
    poke.set()
    return new


def nic_bytes():
    for line in Path("/proc/net/dev").read_text().splitlines():
        name, _, rest = line.partition(":")
        if name.strip() == NIC:
            f = rest.split()
            return int(f[0]), int(f[8])
    return None


# Períodos do gráfico de rede, em minutos. Até LIVE_SPAN a página usa a leitura ao vivo (history); acima, o histórico que o próprio Proxmox grava.
SPANS = {1: None, 2: None, 5: None, 10: None, 30: "hour", 60: "hour", 360: "day", 720: "day", 1440: "day", 10080: "week", 43200: "month"}
net_cache = {}   # minutos -> (quando, resposta)


def net_points(rows, minutes, now, most=240, keys=("netin", "netout"), digits=None):
    """[hora, entrada, saída] em bytes por segundo, com a média de cada trecho; trechos sem medição ficam de fora. Com outras `keys`, o mesmo para elas."""
    rows = [(r["time"], *(r[k] for k in keys)) for r in rows if all(r.get(k) is not None for k in keys) and now - minutes * 60 <= r["time"] <= now]
    gaps = [b[0] - a[0] for a, b in zip(rows, rows[1:])]
    step = max(min(gaps, default=60), -(-minutes * 60 // most))
    parts = {}
    for r in rows:
        parts.setdefault(int(r[0] // step), []).append(r)
    return {"step": step, "points": [[round(sum(c) / len(c), digits if i else None) for i, c in enumerate(zip(*p))] for _, p in sorted(parts.items())]}


def net_history(minutes):
    now, old = time.time(), net_cache.get(minutes)
    if not old or now - old[0] > 25:
        rows = pve("GET", f"/nodes/{NODE}/rrddata?timeframe={SPANS[minutes]}&cf=AVERAGE")
        old = net_cache[minutes] = (now, {**net_points(rows, minutes, now), "cpu": net_points(rows, minutes, now, keys=("cpu",), digits=4)["points"]})
    return old[1]


# Limite do processador pelo calor. Cada perfil age quando o processador chega à temperatura dele ou a ventoinha à rotação dele (um dos dois
# pode faltar): o limite desce para o próximo degrau da lista dele (`down`: [% da frequência máxima, segundos até ele poder descer de novo]).
# Todos valem ao mesmo tempo, e fica o menor. Depois do tempo do próximo degrau da subida (`up`: [%, segundos seguidos podendo subir]), sobe para
# ele; o último é sempre 100%. Um perfil no gatilho segura a subida só no menor degrau dele: o que baixa até 90% não prende em 50% o que outro
# baixou. Desligado, o painel não toca no limite.
HEAT_FILE = SETTINGS / "limite-cpu.json"
HEAT_PCT = Path(E.get("HEAT_PCT", "/sys/devices/system/cpu/intel_pstate/max_perf_pct"))
CPUFREQ = "/sys/devices/system/cpu/cpu[0-9]*/cpufreq/"
MAX_HEATS, MAX_CUTS = 10, 20
NO_HEAT = {"on": False, "every": 5, "up": [[n, 60] for n in range(50, 101, 10)], "profiles": []}


def clean_heat(d, code="heat"):
    num = lambda v, a, b: type(v) is int and a <= v <= b
    maybe = lambda v, a, b: v is None or num(v, a, b)
    # cada porcentagem uma vez só, com o tempo dela
    steps = lambda l, top: isinstance(l, list) and 1 <= len(l) <= MAX_CUTS and all(isinstance(v, list) and len(v) == 2 and num(v[0], 20, top) and num(v[1], 1, 3600) for v in l) and len({v[0] for v in l}) == len(l)
    if not (isinstance(d, dict) and type(d.get("on")) is bool and num(d.get("every"), 2, 60) and steps(d.get("up"), 100) and max(d["up"])[0] == 100
            and isinstance(d.get("profiles"), list) and len(d["profiles"]) <= MAX_HEATS):
        raise Refuse(code)
    out = []
    for x in d["profiles"]:
        if not (isinstance(x, dict) and isinstance(x.get("name"), str) and 0 < len(x["name"].strip()) <= 40
                and maybe(x.get("temp"), 30, 100) and maybe(x.get("rps"), 1, 500) and (x.get("temp") or x.get("rps"))
                and steps(x.get("down"), 99)
                and (x.get("id") is None or isinstance(x["id"], str) and re.fullmatch(r"h-[0-9a-f]{8}", x["id"]))):
            raise Refuse(code)
        out.append({"id": x.get("id") or "h-" + secrets.token_hex(4), "name": x["name"].strip(), "temp": x.get("temp"), "rps": x.get("rps"), "down": sorted(x["down"], reverse=True)})
    if len({x["id"] for x in out}) < len(out):
        raise Refuse(code)
    return {**{k: d[k] for k in ("on", "every")}, "up": sorted(d["up"]), "profiles": out}


try:
    heat = clean_heat(json.loads(HEAT_FILE.read_text()))
except FileNotFoundError:
    heat = NO_HEAT
COOL = {"limit": 100, "by": None, "cold": None, "hold": {}}   # limite em vigor, quem o pôs, desde quando nenhum perfil age, e até quando cada um espera
heat_now = COOL
heat_poke = threading.Event()


def save_heat(d):
    global heat
    new = clean_heat(d)
    with lock:
        write_private(HEAT_FILE, new)
        heat = new
    heat_poke.set()
    return new


def heat_step(conf, now, temp, rps, clock):
    """O próximo estado, dadas a temperatura (°C) e a rotação (por segundo). Sem nenhuma leitura, fica como está."""
    if temp is None and rps is None:
        return {**now, "cold": None}
    top, who, limit, by, hold = 101, None, now["limit"], now["by"], {i: t for i, t in now["hold"].items() if t > clock}
    for x in conf["profiles"]:
        if x["temp"] and temp is not None and temp >= x["temp"] or x["rps"] and rps is not None and rps >= x["rps"]:
            if x["down"][-1][0] < top:   # `down` vai do maior para o menor
                top, who = x["down"][-1][0], x["name"]
            to = next((s for s in x["down"] if s[0] < now["limit"]), None)
            if to and x["id"] not in hold:   # a espera de um perfil não segura os outros
                hold[x["id"]] = clock + to[1]
                if to[0] < limit:
                    limit, by = to[0], x["name"]
    if limit >= min(top, 100) or limit < now["limit"]:
        return {"limit": limit, "by": by, "cold": None, "hold": hold}
    cold = clock if now["cold"] is None else now["cold"]
    to = next(s for s in conf["up"] if s[0] > limit)
    if clock - cold >= to[1]:
        limit, cold = min(to[0], top), clock
        by = who if limit == top else by
    return {"limit": limit, "by": by if limit < 100 else None, "cold": cold if limit < min(top, 100) else None, "hold": hold}


def heat_wait(conf, now, clock):
    """Segundos até a próxima conferência: o intervalo normal ou, antes dele, o fim de uma espera."""
    ends = list(now["hold"].values())
    if now["cold"] is not None:
        ends.append(now["cold"] + next(s for s in conf["up"] if s[0] > now["limit"])[1])
    return max(1, min([conf["every"], *(t - clock for t in ends if t > clock)]))


def set_limit(n):
    HEAT_PCT.write_text(str(n))


def heat_tick():
    """Uma conferência: lê os sensores e, se for o caso, muda o limite."""
    global heat_now
    conf, f = heat, None
    if any(x["rps"] for x in conf["profiles"]):
        f = fan()
    temp, rps = cpu_temp(), f and f[0] / 60
    clock = time.monotonic()
    new = heat_step(conf, heat_now, temp, rps, clock)
    if new["limit"] != heat_now["limit"]:
        set_limit(new["limit"])
        print(f"limite do processador: {heat_now['limit']}% -> {new['limit']}% ({new['by'] or 'frio'}; {temp} °C, {round(rps, 1) if rps else '-'} rot/s)", flush=True)
    heat_now = new
    return heat_wait(conf, new, clock)


def poll_heat():
    global heat_now
    was = False
    while HEAT_PCT.exists():
        heat_poke.clear()
        conf, wait = heat, None
        try:
            if conf["on"]:
                if not was:   # o que uma execução anterior tenha deixado não vale mais
                    set_limit(100)
                    heat_now, was = COOL, True
                wait = heat_tick()
            elif was:
                set_limit(100)
                heat_now, was = COOL, False
        except OSError as e:
            print("limite do processador:", repr(e), file=sys.stderr, flush=True)
            wait = conf["every"]
        heat_poke.wait(wait)


def leave(*_):
    """O serviço está parando: o processador não pode ficar limitado sem ninguém para devolver."""
    try:
        if heat["on"] and HEAT_PCT.exists():
            set_limit(100)
    except OSError:
        pass
    os._exit(0)


def cpu_clock():
    """Frequência média dos núcleos agora e o máximo do processador, em MHz, com o limite em vigor."""
    out = {}
    try:
        l = [int(Path(f).read_text()) for f in glob.glob(CPUFREQ + "scaling_cur_freq")]
        out = {"mhz": round(sum(l) / len(l) / 1000), "maxmhz": max(int(Path(f).read_text()) for f in glob.glob(CPUFREQ + "cpuinfo_max_freq")) // 1000}
    except (OSError, ValueError, ZeroDivisionError):
        pass
    return {**out, "limit": heat_now["limit"] if heat["on"] and HEAT_PCT.exists() else None, "limitBy": heat_now["by"]}


def cpu_ticks():
    """(total, ocioso) do host em /proc/stat; o tempo das máquinas virtuais já está dentro de "user"."""
    f = [int(x) for x in Path("/proc/stat").read_text().split("\n", 1)[0].split()[1:9]]
    return sum(f), f[3] + f[4]


def cpu_share(last, now):
    return min(1, max(0, 1 - (now[1] - last[1]) / (now[0] - last[0]))) if now[0] > last[0] else None


host_cpu = {"cpu": None}   # uso da CPU do host no último segundo


def poll_cpu():
    """O Proxmox só recalcula a CPU a cada poucos segundos; aqui a leitura é direto do kernel, uma vez por segundo."""
    last = since = None
    n = 0
    while True:
        try:
            now, n = cpu_ticks(), n + 1
            if last:
                host_cpu["cpu"] = cpu_share(last, now)
            last, since = now, since or now
            if n % 4 == 0:   # para o gráfico: o uso dos 4 segundos inteiros
                v, since = cpu_share(since, now), now
                if not watch["cpu"]:
                    cpu_log.clear()
                elif v is not None:
                    cpu_log.append([round(time.time()), round(v, 4)])
        except (OSError, ValueError, IndexError) as e:
            host_cpu["cpu"] = last = since = None
            print("cpu:", repr(e), file=sys.stderr, flush=True)
        time.sleep(1)


def poll_pve():
    last, asked = None, True
    while True:
        try:
            now, b = time.time(), nic_bytes() if watch["net"] else None
            if not watch["net"]:
                history.clear()
                last = None
            if last and b:
                dt = now - last[0]
                history.append([round(now), max(0, b[0] - last[1][0]) / dt, max(0, b[1] - last[1][1]) / dt])
            if b:
                last = (now, b)
            if not asked and not watching() and not slow and now - state["updated"] < READ_EVERY:
                asked = poke.wait(4 if watch["net"] else READ_EVERY)   # página fechada: só a rede, para o gráfico não ter buracos
                poke.clear()
                continue
            res = pve("GET", "/cluster/resources")
            n = pve("GET", f"/nodes/{NODE}/status")
            guests, storages, cpu = [], [], n.get("cpu", 0)
            for r in res:
                if r["type"] in ("lxc", "qemu") and not r.get("template"):
                    v = r["vmid"]
                    used, total = (r.get("disk", 0), r.get("maxdisk", 0)) if r["type"] == "lxc" \
                        else vm_disk.get(v, (None, r.get("maxdisk", 0)))
                    # uma VM suspensa vem com o estado do QEMU ("paused"...): segue ligada, ocupando a RAM
                    qmp = r["status"] if r["type"] == "qemu" and r["status"] not in ("running", "stopped", "unknown") else None
                    on = r["status"] == "running" or bool(qmp)
                    more, conf, sleeps = card_conf(r["type"], v, on)
                    if r["type"] == "qemu":
                        disks = disk_use(conf["disks"], vm_fs.get(v), written) if on else []
                        total = total if on else sum(d["size"] for d in conf["disks"]) or total
                    else:
                        mounts = ct_mounts.get(v, {})
                        disks = [{"id": d["id"], "at": [d["at"]], "size": d["size"], "used": u, "total": n, "how": "guest" if u is not None else None}
                                 for d in conf["disks"] if "storage" in d for u, n in [(used, total) if d["id"] == "rootfs" else mounts.get(d["id"], (None, d["size"]))]] if on else []
                    swap, top = (ct_memory(v)[1], conf["ram"]["swap"] << 20) if r["type"] == "lxc" else vm_swap.get(v, (None, None))
                    guests.append({
                        **more, "id": v, "type": r["type"], "name": r.get("name", str(v)), "status": "running" if on else r["status"],
                        "paused": qmp, "canResume": qmp in RESUMABLE, "canHibernate": sleeps,
                        "lock": r.get("lock"), "cpu": r.get("cpu", 0), "cpus": r["type"] == "lxc" and more["hw"]["cores"] or r.get("maxcpu", 0),
                        "mem": r.get("mem", 0), "maxmem": r.get("maxmem", 0),
                        # sem dados do convidado, o PVE devolve a memória do processo no host
                        "memHost": r["type"] == "qemu" and on and r.get("mem") == r.get("memhost"),
                        "disk": used if on else None, "maxdisk": total, "disks": disks, "uptime": r.get("uptime", 0),
                        "ip": tag_ip(r.get("tags", "")), "conf": conf, "swap": swap, "maxswap": top})
                elif r["type"] == "storage":
                    storages.append({"name": r["storage"], "kind": r.get("plugintype"), "used": r.get("disk", 0),
                                     "total": r.get("maxdisk", 0), "ok": r.get("status") == "available"})
                elif r["type"] == "node" and r.get("node") == NODE:
                    cpu = r.get("cpu", cpu)
            guests.sort(key=lambda g: (g["status"] != "running", g["id"]))
            node = {"name": NODE, "cpu": cpu, "cpus": n["cpuinfo"]["cpus"], "model": n["cpuinfo"]["model"],
                    "mem": n["memory"]["used"], "maxmem": n["memory"]["total"], "swap": n["swap"]["used"],
                    "maxswap": n["swap"]["total"], "disk": n["rootfs"]["used"], "maxdisk": n["rootfs"]["total"],
                    "uptime": n["uptime"], "load": n["loadavg"], "version": n["pveversion"].split("/")[1],
                    "kernel": n["current-kernel"]["release"], "temp": cpu_temp(), "fan": fan()}
            with lock:
                state.update(node=node, guests=guests, storages=sorted(storages, key=lambda s: s["name"]),
                             restart=planned_restart(), error=None, updated=time.time())
        except Exception as e:  # o painel continua no ar e mostra o erro
            print("coleta:", repr(e), file=sys.stderr, flush=True)
            with lock:
                state["error"] = str(e) or type(e).__name__
        asked = poke.wait(4)
        poke.clear()


# Os argumentos são os serviços que estão nos ajustes: o `list-units` só traz os carregados, e um serviço parado que
# falta nele pode continuar instalado. "L|not-found" é o que diz que ele não existe mais.
DOCKER_PS = """if command -v docker >/dev/null 2>&1; then
  docker ps -a --format 'D|{{.Names}}|{{.State}}|{{.Status}}|{{.Label "com.docker.compose.project"}}|{{.Image}}|{{.Label "com.docker.compose.service"}}|{{.Label "com.docker.compose.depends_on"}}' || echo DOCKERDOWN
fi
"""
PROBE = DOCKER_PS + """[ $# -eq 0 ] || systemctl show -p LoadState --value -- "$@" 2>/dev/null | sed -n '/./s/^/L|/p'
echo SYSTEMD
systemctl list-units --type=service --all --no-legend --plain && echo FIM
"""
SERVICES_FILE = SETTINGS / "servicos.json"   # vmid -> serviços escolhidos pelo usuário; sem entrada = automático
UNIT_RE = re.compile(r"[A-Za-z0-9:_.\\@-]{1,200}")
try:
    chosen = json.loads(SERVICES_FILE.read_text())
except FileNotFoundError:
    chosen = {}
# vmid -> serviços parados por aqui: no automático eles sumiriam do cartão, e não haveria onde ligar de novo
STOPPED_FILE = DATA / "servicos-parados.json"
try:
    stopped = json.loads(STOPPED_FILE.read_text())
except (FileNotFoundError, ValueError):
    stopped = {}
stopped_lock = threading.Lock()


def remember_stopped(vmid, add=(), drop=()):
    global stopped
    with stopped_lock:
        old = set(stopped.get(str(vmid), []))
        new = (old | set(add)) - set(drop)
        if new != old:
            stopped = {**{k: v for k, v in stopped.items() if k != str(vmid)}, **({str(vmid): sorted(new)} if new else {})}
            write_private(STOPPED_FILE, stopped)


DURATION = re.compile(r"^(?:about |less than )?(an?|\d+) (second|minute|hour|day|week|month|year)s?", re.I)


def docker_status(state, text):
    """Status do Docker ("Up 4 hours (healthy)") em partes, para cada idioma montar a sua frase."""
    if state in ("created", "restarting"):
        return {"st": {"created": "never"}.get(state, state)}
    m = re.match(r"^(?:Up|Exited \(\d+\)) (.+)$", text)
    d = m and DURATION.match(m[1])
    if not d:
        return {"st": "raw", "status": text}
    health = "unhealthy" if "(unhealthy)" in text else "starting" if "(health: starting)" in text else \
        "paused" if "(Paused)" in text else None
    return {"st": "up" if text.startswith("Up") else "ago", "n": 1 if d[1][0] in "aA" else int(d[1]),
            "unit": d[2].lower(), "health": health}


# Itens dos ajustes (stacks, serviços escolhidos, consoles) que não existem mais. Somem da tela na hora e, depois de um dia
# sem voltar, também dos arquivos: um `docker compose down` ou uma atualização apaga o container só por um tempo.
GONE_AFTER = 86400
GONE_RE = re.compile(r"No such container|Unit \S+ (?:not found|could not be found|not loaded)", re.I)
missing = {}   # (vmid, tipo, nome) -> desde quando; (vmid, None, None) = a máquina inteira


def in_settings(vmid):
    """O que os ajustes citam desta máquina: {(tipo, nome)}"""
    return {(i["kind"], i["name"]) for s in stacks for i in s["items"] if i["vmid"] == vmid} | {
        ("service", n) for l in (chosen, stopped) for n in l.get(str(vmid), [])} | {
        ("service", a["service"]) for a in apps["apps"] if a["vmid"] == vmid and a.get("service")}


def is_gone(vmid, kind, name):
    return (vmid, kind, name) in missing or (vmid, None, None) in missing


def mark_missing(vmid, gone):
    for k in [k for k in list(missing) if k[0] == vmid and k[1] and k[1:] not in gone]:
        missing.pop(k, None)
    for g in gone:
        missing.setdefault((vmid, *g), time.time())


def watching():
    return time.monotonic() - viewed < IDLE_AFTER


def view():
    """A página pediu o estado. Se ninguém olhava, lê os CTs de novo e espera um pouco, para não mostrar estado velho."""
    global viewed
    with view_lock:
        now = time.monotonic()
        gap, viewed = now - viewed, now
        if gap >= IDLE_AFTER:
            for k, t in list(missing.items()):   # o tempo sem leituras não conta para o GONE_AFTER
                missing[k] = t + gap
            fresh.clear()
            wake.set()
            poke.set()
    fresh.wait(4)


def forget_missing():
    """Tira dos ajustes o que sumiu há mais de GONE_AFTER."""
    global stacks, chosen, stopped, consoles, pace, machines
    now = time.time()
    with lock:
        if state["error"] or not state["updated"]:
            return   # sem uma leitura boa não dá para dizer que uma máquina sumiu
        ids = {g["id"] for g in state["guests"]} | set(servers) | {0}
        used = {i["vmid"] for s in stacks for i in s["items"]} | {int(k) for k in (*chosen, *stopped)} | set(consoles) | {x["vmid"] for x in pace["profiles"]} | set(pace["off"]) | set(machines)
        for k in [k for k in list(missing) if not k[1] and (k[0] in ids or k[0] not in used)]:
            missing.pop(k, None)
        for v in used - ids:
            missing.setdefault((v, None, None), now)
        old = {k for k, t in list(missing.items()) if now - t > GONE_AFTER}
        if not old or any(j["running"] for j in jobs.values()):
            return
        dead = lambda *k: k in old or (k[0], None, None) in old
        new = [{**s, "items": [i for i in s["items"] if not dead(i["vmid"], i["kind"], i["name"])]} for s in stacks]
        if new != stacks:
            write_private(STACKS_FILE, new)
            stacks = new
        # uma escolha que fica vazia continua valendo: apagá-la voltaria ao automático
        new = {v: [n for n in l if not dead(int(v), "service", n)] for v, l in chosen.items() if (int(v), None, None) not in old}
        if new != chosen:
            write_private(SERVICES_FILE, new)
            chosen = new
        new = {i: c for i, c in consoles.items() if (i, None, None) not in old}
        if new != consoles:
            write_private(CONSOLES_FILE, list(new.values()))
            consoles = new
        new = clean_pace({**pace, "off": [v for v in pace["off"] if (v, None, None) not in old], "profiles": [x for x in pace["profiles"] if (x["vmid"], None, None) not in old]})
        if new != pace:
            write_private(PACE_FILE, new)
            pace = new
        new = {i: m for i, m in machines.items() if (i, None, None) not in old}   # o número pode voltar em outra máquina
        if new != machines:
            write_private(MACHINES_FILE, {str(k): v for k, v in new.items()})
            machines = new
        with stopped_lock:
            new = {v: l for v, l in ((v, [n for n in l if not dead(int(v), "service", n)]) for v, l in stopped.items()) if l}
            if new != stopped:
                write_private(STOPPED_FILE, new)
                stopped = new
        for k in old:
            missing.pop(k, None)
    print(f"ajustes: retirado o que não existe mais: {sorted(map(str, old))}", flush=True)


def service_item(name, load, active, sub):
    st = "failed" if active == "failed" else "active" if sub == "running" else "idle" if sub == "waiting" else "done" if active == "active" else \
        "activating" if active in ("activating", "reloading") else "missing" if load == "not-found" else "inactive"
    return {"kind": "service", "name": name, "st": st, "on": active in ("active", "reloading"),
            "bad": st in ("failed", "activating"), "group": ""}


def read_units(lines):
    """Linhas do `systemctl list-units` -> {nome: (load, active, sub, descrição)}"""
    out = {}
    for l in lines:
        p = l.split(None, 4)
        if len(p) >= 4 and p[0].endswith(".service"):
            out[p[0][:-8]] = (p[1], p[2], p[3], p[4].strip() if len(p) > 4 else "")
    return out


def auto_service(name, load, active, sub):
    """Regra automática: o que falhou e o que está rodando, menos o básico de todo Linux."""
    return active == "failed" or (sub == "running" and not BASE_SERVICES.match(name))


def inspect(vmid):
    if vmid >= EXT:
        return inspect_server(vmid)
    if is_vm(vmid):
        agent_next.pop(vmid, None)
        return agent_inside(vmid)
    old = inner.get(vmid, {})
    try:
        ask = asked_units(vmid)
        inner[vmid] = parse_probe(vmid, pct(vmid, "sh", "-c", PROBE, "sh", *ask), ask)
    except Exception as e:
        msg = {"error": "innertimeout"} if isinstance(e, subprocess.TimeoutExpired) else {"error": "inner", "detail": str(e)}
        inner[vmid] = {"items": old.get("items", []), "custom": old.get("custom", False), "error": msg}
        return
    keep_synced(vmid)


def asked_units(vmid):
    return sorted(n + ".service" for k, n in in_settings(vmid) if k == "service")


def docker_items(lines):
    items = [{"kind": "docker", "name": p[1], "on": p[2] == "running", **docker_status(p[2], p[3]),
              "group": p[4], "image": p[5], "bad": "unhealthy" in p[3],
              "svc": p[6], "deps": [d.split(":")[0] for d in p[7].split(",") if d]} for p in (l.split("|") for l in lines) if len(p) == 8 and p[0] == "D"]
    return sorted(items, key=lambda i: (not i["on"], i["group"], i["name"]))


boxes = {}   # VM -> os containers dela que estão ligados


def vm_boxes(vmid):
    r = vm_exec(vmid, "sh", "-c", DOCKER_PS)
    if r.returncode or "DOCKERDOWN" in r.stdout:
        raise Refuse("inner", detail=(r.stderr.strip() or "Docker")[:160])
    return [i for i in docker_items(r.stdout.splitlines()) if i["on"]]


AGENT_EVERY = 300   # cada pergunta ao agente abre o `qm` (Perl), que gasta ~0,7 s de CPU
agent_next = {}     # VM -> quando perguntar de novo


def vm_inner(items, error=None):
    """Uma VM mostra só os containers: os serviços dela não são lidos."""
    return {"items": items, "custom": False, "systemd": False, "error": error}


def agent_inside(vmid):
    """Swap e containers de uma VM Linux, numa pergunta só ao agente. Os containers servem para fechar e ligar um por vez."""
    now = time.monotonic()
    if now < agent_next.get(vmid, 0):
        return
    agent_next[vmid] = now + AGENT_EVERY
    cur, _ = read_conf("qemu", vmid)
    if not cur.get("ostype", "").startswith("l2") or not re.match(r"(enabled=)?1\b", cur.get("agent", "")):
        for d in (vm_swap, boxes, inner):
            d.pop(vmid, None)
        return
    try:
        r = vm_exec(vmid, "sh", "-c", "cat /proc/meminfo; echo DOCKER\n" + DOCKER_PS + "[ ! -s /var/lib/neon-pace/list ] || echo PACING")
        mem, ps = r.stdout.split("DOCKER\n", 1)
        vm_swap[vmid] = swap_of(mem)
    except Exception:   # há sistemas que proíbem rodar comandos pelo agente, mas deixam ler arquivos
        boxes.pop(vmid, None)
        old = inner.get(vmid)
        if old:   # já respondeu antes: fica a última lista, com o aviso
            inner[vmid] = {**old, "error": {"error": "innertimeout"}}
        agent_swap(vmid)
        if old or vmid not in vm_swap:
            agent_next[vmid] = now + 60   # a VM pode estar ligando
        return
    lines = ps.splitlines()
    if "DOCKERDOWN" in lines:
        boxes.pop(vmid, None)
        inner[vmid] = vm_inner([], {"error": "dockerdown"})
        agent_next[vmid] = now + 60
        return
    items = docker_items(lines)
    if "PACING" in lines:
        agent_next[vmid] = now + 30   # os containers estão subindo um por vez
    have = {i["name"] for i in items}
    mark_missing(vmid, {(k, n) for k, n in in_settings(vmid) if k == "docker" and n not in have})
    inner[vmid] = vm_inner(items)
    boxes[vmid] = [i for i in items if i["on"]]
    keep_synced(vmid)


def parse_probe(vmid, r, asked=()):
    """Saída da PROBE -> containers e serviços da máquina."""
    lines = r.stdout.splitlines()
    if "SYSTEMD" not in lines or lines[-1] != "FIM":
        raise RuntimeError((r.stderr.strip() or "?")[:160])
    cut = lines.index("SYSTEMD")
    items, down = docker_items(lines[:cut]), "DOCKERDOWN" in lines[:cut]
    units, pick = read_units(lines[cut + 1:-1]), chosen.get(str(vmid))
    units_now[vmid] = {n: u[:3] for n, u in units.items()}
    load, have = [l[2:] for l in lines[:cut] if l.startswith("L|")], {i["name"] for i in items}
    gone = {("service", n[:-8]) for n, l in zip(asked, load) if l == "not-found" or l == "list" and n[:-8] not in units} if len(load) == len(asked) else set()
    if not down:
        gone |= {(k, n) for k, n in in_settings(vmid) if k == "docker" and n not in have}
    mark_missing(vmid, gone)
    if pick is None:
        remember_stopped(vmid, drop=[n for n in stopped.get(str(vmid), []) if n in units and units[n][1] == "active"])
        names = [n for n, u in units.items() if auto_service(n, *u[:3])]
        names += [n for n in stopped.get(str(vmid), []) if n not in names]
    else:
        names = pick
    items += [service_item(n, *units.get(n, ("", "inactive", "dead"))[:3]) for n in sorted(names, key=str.lower) if ("service", n) not in gone]
    return {"items": items, "custom": pick is not None, "systemd": "NOSYSTEMD" not in lines,
            "error": {"error": "dockerdown"} if down else None}


def all_services(vmid):
    """Todos os serviços do CT, para o usuário escolher quais aparecem no cartão."""
    if vmid not in inner:
        raise Refuse("notrunning")
    files = "systemctl list-unit-files --type=service --no-legend"
    r = run(vmid, "sh", "-c", f"{files} 2>/dev/null; echo SYSTEMD\n{REMOTE_UNITS}\necho FIM" if vmid >= EXT else
            f"{files} && echo SYSTEMD && systemctl list-units --type=service --all --no-legend --plain && echo FIM")
    lines = r.stdout.splitlines()
    if "SYSTEMD" not in lines or lines[-1] != "FIM":
        raise Refuse("inner", detail=(r.stderr.strip() or "?")[:160])
    cut = lines.index("SYSTEMD")
    units = {n: u for n, u in read_units(lines[cut + 1:-1]).items() if u[0] == "loaded"}
    for l in lines[:cut]:
        p = l.split()
        # modelos (nome@) não são serviços; apelidos já aparecem com o nome verdadeiro; mascarados nunca rodam
        if len(p) >= 2 and p[0].endswith(".service") and not p[0].endswith("@.service") and p[1] not in ("alias", "masked"):
            units.setdefault(p[0][:-8], ("loaded", "inactive", "dead", ""))
    pick = chosen.get(str(vmid))
    for n in [n for n in pick or [] if not is_gone(vmid, "service", n)]:
        units.setdefault(n, ("not-found", "inactive", "dead", ""))
    return {"custom": pick is not None, "services": [
        {**service_item(n, *u[:3]), "desc": u[3], "auto": auto_service(n, *u[:3]), "base": bool(BASE_SERVICES.match(n)),
         "shown": n in pick if pick is not None else auto_service(n, *u[:3])}
        for n, u in sorted(units.items(), key=lambda x: x[0].lower())]}


def valid_services(show):
    return isinstance(show, list) and len(show) <= 500 and all(isinstance(n, str) and UNIT_RE.fullmatch(n) for n in show)


def choose_services(vmid, show):
    """Guarda a escolha do usuário; None volta ao automático."""
    global chosen
    if vmid not in inner:
        raise Refuse("notrunning")
    if show is not None and not valid_services(show):
        raise Refuse("invalid")
    with lock:
        new = {k: v for k, v in chosen.items() if k != str(vmid)}
        if show is not None:
            new[str(vmid)] = sorted(set(show))
        write_private(SERVICES_FILE, new)
        chosen = new
    inspect(vmid)


def agent_disk(vmid):
    try:
        fs = pve("GET", f"/nodes/{NODE}/qemu/{vmid}/agent/get-fsinfo", timeout=8)["result"]
        vm_fs[vmid] = fs
        seen = {f["name"]: f for f in fs if f.get("total-bytes")}
        if seen:
            vm_disk[vmid] = (sum(f["used-bytes"] for f in seen.values()), sum(f["total-bytes"] for f in seen.values()))
    except Exception:
        vm_disk.pop(vmid, None)  # sem agente (ou sem suporte): só o tamanho do disco
        vm_fs.pop(vmid, None)


def ct_disks(vmid):
    """Uso dos discos de um CT além do rootfs. As pastas do host não são discos dele."""
    with lock:
        disks = [d for g in state["guests"] if g["id"] == vmid for d in g["conf"]["disks"] if d["id"] != "rootfs" and "storage" in d]
    out = {}
    try:
        for d in disks:
            m = re.search(r"\n\S.*?\s(\d+)\s+(\d+)\s+\d+\s+\S+\s+/", pct(vmid, "df", "-P", "-B1", d["at"]).stdout)
            if m:
                out[d["id"]] = int(m[2]), int(m[1])
    except (OSError, subprocess.SubprocessError):
        pass
    ct_mounts[vmid] = out


def disk_place(x):
    """Que discos do Proxmox (sata1, scsi0...) podem ser este, pelo que o guest agent conta dele."""
    m = re.search(r"drive-((?:scsi|sata|ide|virtio)\d+)$", x.get("serial") or "")
    if m:
        return m[1]
    bus, unit, target, kind = x.get("bus") or 0, x.get("unit") or 0, x.get("target") or 0, x.get("bus-type")
    slot = (x.get("pci-controller") or {}).get("slot", 0)
    return {"scsi": f"scsi{unit + target}", "sata": f"sata{bus + unit + target}", "ide": f"ide{bus * 2 + unit}", "virtio": f"virtio{slot - 10}"}.get(kind)


def disk_use(disks, fs, wrote):
    """Uma linha por disco de uma VM. `how`: guest = o sistema dela informou; written = só se sabe quanto foi gravado; None = só o tamanho."""
    found = {}
    for f in {f.get("name"): f for f in fs or [] if f.get("total-bytes")}.values():
        at = {disks[0]["id"]} if len(disks) == 1 else {disk_place(x) for x in f.get("disk", [])}
        if len(at) == 1:   # um volume que passa por vários discos não diz quanto cada um tem
            found.setdefault(at.pop(), []).append(f)
    out = []
    for d in disks:
        l = found.get(d["id"], [])
        used, total = sum(f["used-bytes"] for f in l), sum(f["total-bytes"] for f in l)
        x = {"id": d["id"], "size": d["size"]}
        if l and (total <= d["size"] * 1.01 or not d["size"]):
            out.append({**x, "used": used, "total": total, "how": "guest", "at": [f["mountpoint"] for f in l if f.get("mountpoint")]})
        elif d.get("vol") in wrote and d["size"]:
            out.append({**x, "used": min(wrote[d["vol"]], d["size"]), "total": d["size"], "how": "written", "at": []})
        else:
            out.append({**x, "used": None, "total": d["size"], "how": None, "at": []})
    return out


def swap_of(meminfo):
    m = dict(re.findall(r"^(\w+):\s+(\d+) kB", meminfo, re.M))
    total = int(m["SwapTotal"]) << 10
    return total - (int(m["SwapFree"]) << 10), total


def agent_swap(vmid):
    """Swap de uma VM Linux, lendo só o arquivo. Pelo agente isso exige root."""
    try:
        vm_swap[vmid] = swap_of(as_root("get", f"/nodes/{NODE}/qemu/{vmid}/agent/file-read", file="/proc/meminfo")["content"])
    except Exception:
        vm_swap.pop(vmid, None)


reserved = {}   # storage -> {"disks": soma dos discos criados, "other": dados fora deles (só ZFS)}


def poll_reserved():
    """Quanto cada storage teria de guardar se todos os discos de CTs e VMs enchessem."""
    def out(*cmd):
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if r.returncode:
            raise RuntimeError(r.stderr.strip()[:200])
        return r.stdout.splitlines()
    while True:
        try:
            pools = {x["storage"]: x for x in json.loads("".join(out("pvesh", "get", "/storage", "--output-format", "json")))}
            with lock:
                active = [s["name"] for s in state["storages"] if s["ok"]]
            new, wrote = {}, {}
            for name in active:
                conf = pools.get(name, {})
                try:   # quanto cada disco já ocupa: serve para os que a máquina não sabe dizer
                    if conf.get("type") == "lvmthin":
                        rows = [l.split() for l in out("lvs", "--noheadings", "--units", "b", "--nosuffix", "-o", "lv_name,lv_size,data_percent", conf["vgname"])]
                        wrote.update({f"{name}:{x[0]}": int(int(x[1]) * float(x[2]) / 100) for x in rows if len(x) == 3})
                    elif conf.get("type") == "zfspool":
                        wrote.update({f"{name}:{k.rsplit('/', 1)[1]}": int(n) for k, n in (l.split("\t") for l in out("zfs", "list", "-Hp", "-t", "volume", "-o", "name,referenced", "-r", conf["pool"]))})
                except (RuntimeError, ValueError, KeyError) as e:
                    print("gravado:", name, repr(e), file=sys.stderr, flush=True)
                if not {"images", "rootdir"} & set(conf.get("content", "").split(",")):
                    continue
                vols = [l.split() for l in out("pvesm", "list", name)[1:]]
                vols = [v for v in vols if len(v) >= 5 and v[2] in ("images", "rootdir")]
                other = 0
                if conf.get("type") == "zfspool":   # o pool também guarda pastas comuns, que ocupam sem reservar
                    used = dict(l.split("\t") for l in out("zfs", "list", "-Hp", "-o", "name,used", "-r", conf["pool"]))
                    mine = sum(int(used.get(conf["pool"] + "/" + v[0].split(":", 1)[1], 0)) for v in vols)
                    other = max(0, int(used[conf["pool"]]) - mine)
                new[name] = {"disks": sum(int(v[3]) for v in vols), "other": other}
            with lock:
                reserved.clear()
                reserved.update(new)
                written.clear()
                written.update(wrote)
        except Exception as e:
            print("reserva:", repr(e), file=sys.stderr, flush=True)
        time.sleep(300 if reserved else 10)


def poll_inner():
    n = 0
    with ThreadPoolExecutor(5) as ex:
        while True:
            with lock:
                on = [(g["id"], g["type"]) for g in state["guests"] if g["status"] == "running" and not g.get("paused")]
            for v in {v for v in inner if v < EXT} - {i for i, _ in on}:
                inner.pop(v, None)
                synced.pop(v, None)
            for v in agent_next.keys() - {i for i, _ in on}:
                for d in (agent_next, boxes, vm_swap, synced):
                    d.pop(v, None)
            jobs = [ex.submit(inspect, i) for i, t in on if t == "lxc"]
            if n % 4 == 0:
                jobs += [ex.submit(agent_disk if t == "qemu" else ct_disks, i) for i, t in on]
            jobs += [ex.submit(agent_inside, i) for i, t in on if t == "qemu"]
            for j in jobs:
                j.result()
            n += 1
            try:
                forget_missing()
            except Exception as e:
                print("ajustes:", repr(e), file=sys.stderr, flush=True)
            fresh.set()
            if not wake.wait(READ_EVERY if on else 2) and not watching():
                wake.wait()   # página fechada: não gasta CPU dos CTs; view() e as ações acordam
                n = 0
            wake.clear()


auth_lock = threading.Lock()
fails = {}                        # ip -> horários das tentativas erradas
try:
    sessions = json.loads(SESSIONS.read_text())   # sha256(token) -> {"user","exp"}
except (OSError, ValueError):
    sessions = {}


THEMES_FILE = SETTINGS / "temas.json"   # temas criados pelo usuário, iguais em todos os aparelhos
MAX_THEMES = 50


def read_themes():
    try:
        return json.loads(THEMES_FILE.read_text())
    except FileNotFoundError:
        return []


LOOKS = ("glass", "flat", "round", "serif", "bold", "terminal", "blueprint")


def clean_theme(d, tid):
    """Tema só com os campos conhecidos, todos conferidos."""
    if not isinstance(d, dict):
        raise Refuse("theme")
    name, glow = d.get("name"), d.get("glow")
    colors = {c: d.get(c) for c in ("bg", "panel", "text", "halo", "low", "mid", "high", "on", "off")}
    if not (isinstance(name, str) and 0 < len(name.strip()) <= 40 and type(glow) is int and 0 <= glow <= 150
            and all(isinstance(v, str) and re.fullmatch(r"#[0-9a-fA-F]{6}", v) for v in colors.values())):
        raise Refuse("theme")
    return {"id": tid, "name": name.strip(), **colors, "glow": glow, "fx": d.get("fx") is True,
            "look": d["look"] if d.get("look") in LOOKS else "glass"}


def theme_action(path, d):
    """Salva (cria ou altera) ou apaga um tema."""
    with lock:
        themes = {x["id"]: x for x in read_themes()}
        tid = d.get("id") if isinstance(d.get("id"), str) else None
        if path.endswith("/apagar"):
            if tid not in themes:
                raise Refuse("notfound")
            del themes[tid]
            out = {"ok": True}
        else:
            tid = tid if tid in themes else "u-" + secrets.token_hex(6)
            themes[tid] = clean_theme(d, tid)
            out = {"ok": True, "theme": themes[tid]}
        if len(themes) > MAX_THEMES:
            raise Refuse("themelimit", max=MAX_THEMES)
        write_private(THEMES_FILE, list(themes.values()))
        return out


PREFS_FILE = SETTINGS / "preferencias.json"   # login -> tema, idioma, cartões recolhidos, ordem e forma de entrar usados por último


def read_prefs():
    try:
        return json.loads(PREFS_FILE.read_text())
    except FileNotFoundError:
        return {}


BACKS = ("own", "deep", "soft", "red", "orange", "gold", "green", "teal", "blue", "purple", "pink")   # fundos de tema, os mesmos de theme.js; "x-…" é da coleção do próprio tema
PATTERNS = ("own", "none", "grid", "dots", "stripes", "net")


def save_prefs(user, d):
    theme, lang, collapsed, login = (d.get(k) for k in ("theme", "language", "collapsed", "login"))
    projects = d.get("projects", read_prefs().get(user, {}).get("projects", []))   # grupos do Compose recolhidos: "108/nome"
    sections = d.get("sections", read_prefs().get(user, {}).get("sections", []))   # seções fora do padrão: "108/more", "<stack>/stack"
    backs = d.get("backgrounds", read_prefs().get(user, {}).get("backgrounds", {}))   # tema -> fundo escolhido
    span = d.get("network", read_prefs().get(user, {}).get("network", 10))   # período do gráfico de rede, em minutos
    order = d.get("order") or {"group": "none", "sort": "id", "running": True}
    if not (isinstance(order, dict) and order.get("group") in ("none", "ct", "vm", "docker") and order.get("sort") in ("id", "name")
            and type(order.get("running")) is bool and order.get("stacks", "manual") in ("manual", "name")):
        raise Refuse("invalid")
    if not (isinstance(theme, str) and re.fullmatch(r"[a-z0-9-]{1,40}", theme) and lang in [p.stem for p in LANG.glob("*.json")]
            and isinstance(collapsed, list) and len(collapsed) <= 300 and all(type(v) is int and 0 < v < 2 * EXT for v in collapsed)
            and isinstance(projects, list) and len(projects) <= 300
            and all(isinstance(v, str) and re.fullmatch(r"[1-9]\d{0,9}/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", v) for v in projects)
            and isinstance(sections, list) and len(sections) <= 1000
            and all(isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,40}/(more|docker|service|loose|stack)", v) for v in sections)
            and type(span) is int and span in SPANS and isinstance(backs, dict) and len(backs) <= 200
            and all(re.fullmatch(r"[a-z0-9-]{1,40}", k) and isinstance(b, dict) and set(b) == {"color", "pattern"} and isinstance(b["color"], str)
                    and (b["color"] in BACKS or re.fullmatch(r"x-[a-z0-9-]{1,30}", b["color"])) and b["pattern"] in PATTERNS for k, b in backs.items())
            and (login is None or isinstance(login, str) and REALM_RE.fullmatch(login))):
        raise Refuse("invalid")
    new = {"theme": theme, "backgrounds": backs, "network": span, "language": lang, "collapsed": sorted(set(collapsed)), "projects": sorted(set(projects)), "sections": sorted(set(sections)), "login": login,
           "order": {"stacks": "manual", **{k: order[k] for k in ("group", "sort", "running", "stacks") if k in order}}}
    with lock:
        prefs = read_prefs()
        if prefs.get(user) != new:
            write_private(PREFS_FILE, {**prefs, user: new})


STACKS_FILE = SETTINGS / "stacks.json"   # grupos de containers e serviços criados pelo usuário, na ordem em que ligam
MAX_STACKS, MAX_ITEMS = 100, 200
jobs = {}     # id da stack -> andamento do último ligar/desligar tudo
try:
    stacks = json.loads(STACKS_FILE.read_text())
except FileNotFoundError:
    stacks = []


def clean_stack(d, sid_, code="stack"):
    name, items = (d.get("name"), d.get("items")) if isinstance(d, dict) else (None, None)
    if not (isinstance(name, str) and 0 < len(name.strip()) <= 60 and isinstance(items, list) and len(items) <= MAX_ITEMS):
        raise Refuse(code)
    out = []
    for i in items:
        if not (isinstance(i, dict) and type(i.get("vmid")) is int and 0 < i["vmid"] < 2 * EXT and i.get("kind") in ("docker", "service")
                and isinstance(i.get("name"), str) and (NAME_RE if i["kind"] == "docker" else UNIT_RE).fullmatch(i["name"])):
            raise Refuse(code)
        i = {k: i[k] for k in ("vmid", "kind", "name")}
        if i not in out:
            out.append(i)
    out = {"id": sid_, "name": name.strip(), "items": out}
    if d.get("sched"):
        if d["sched"] is not True or type(d.get("on")) is not bool:
            raise Refuse(code)
        out.update(sched=True, on=d["on"], rules=clean_rules(d.get("rules"), code))
    return out


# Uma stack de agendamento ("sched") liga e desliga sozinha: cada regra é uma ação, um horário e os dias da semana (0 = segunda), no
# fuso do host. Um container ou serviço só pode estar em um agendamento; nas stacks comuns ele pode se repetir à vontade.
MAX_RULES = 30
AGENDA_FILE = DATA / "agenda.json"   # até que minuto os horários já foram olhados
LATE = 3600             # desligar atrasado (o painel ou o host estava parado na hora) só até aqui; ligar atrasado vale por um dia
AGENDA_WAIT = 600       # quanto esperar as máquinas responderem antes de agir assim mesmo


def clean_rules(l, code="stack", acts=("start", "stop")):
    if not isinstance(l, list) or len(l) > MAX_RULES:
        raise Refuse(code)
    out, taken_ = [], set()
    for r in l:
        if not (isinstance(r, dict) and r.get("action") in acts and isinstance(r.get("at"), str) and re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", r["at"])
                and isinstance(r.get("days"), list) and r["days"] and all(type(x) is int and 0 <= x <= 6 for x in r["days"])):
            raise Refuse(code)
        days = sorted(set(r["days"]))
        if taken_ & {(x, r["at"]) for x in days}:
            raise Refuse("samehour" if code == "stack" else code, time=r["at"])
        taken_ |= {(x, r["at"]) for x in days}
        out.append({"action": r["action"], "at": r["at"], "days": days})
    return sorted(out, key=lambda r: (not r["action"].startswith("start"), r["at"], r["days"]))   # ligar sempre acima de desligar


def one_schedule(groups):
    """Recusa quando um item está em dois agendamentos."""
    seen = {}
    for s in groups:
        for i in s["items"] if s.get("sched") else ():
            k = (i["vmid"], i["kind"], i["name"])
            if k in seen:
                raise Refuse("inschedule", item=i["name"], stack=seen[k])
            seen[k] = s["name"]


def next_rule(s, now):
    """A próxima vez que o agendamento age: {"action","day","at"}"""
    t = time.localtime(now)
    at = "%02d:%02d" % (t.tm_hour, t.tm_min)
    l = [((d - t.tm_wday) % 7 + (7 if d == t.tm_wday and r["at"] <= at else 0), r["at"], r["action"], d) for r in s["rules"] for d in r["days"]]
    return dict(zip(("at", "action", "day"), min(l)[1:])) if l and s["on"] else None


def due_rules(groups, last, now):
    """O que venceu depois do minuto de `last` até agora: {id: ação}. De vários horários perdidos vale só o último."""
    out = {}
    for m in range(max(int(last) // 60 + 1, int(now) // 60 - 1440), int(now) // 60 + 1):
        t = time.localtime(m * 60)
        at = "%02d:%02d" % (t.tm_hour, t.tm_min)
        for s in groups:
            for r in s["rules"] if s.get("sched") and s["on"] else ():
                if r["at"] == at and t.tm_wday in r["days"]:
                    out[s["id"]] = (r["action"], m * 60)
    return {i: a for i, (a, t) in out.items() if a.startswith("start") or now - t <= LATE}


def agenda_tick(waiting, last, now):
    """Uma olhada nos horários. `waiting`: id -> (ação, até quando esperar as máquinas). Devolve o novo `last`."""
    if now < last:
        return now   # o relógio andou para trás
    with lock:
        groups = {s["id"]: s for s in stacks if s.get("sched")}
    new = due_rules(groups.values(), last, now)
    for i, a in new.items():
        waiting[i] = (a, now + AGENDA_WAIT)
        wake.set()      # sem ninguém olhando a página, a leitura das máquinas está parada
        poke.set()
    status = {g["id"]: g["status"] for g in state["guests"]}
    for i, (a, until) in list(waiting.items()):
        if i in new and now < until:
            continue    # na próxima olhada, já com a leitura nova
        if not groups.get(i, {}).get("on"):
            waiting.pop(i)
            continue
        ready = state["updated"] and all(v in inner or a == "stop" and v < EXT and status.get(v) != "running" for v in {x["vmid"] for x in groups[i]["items"]})
        if not ready and now < until:
            continue
        try:
            stack_start(i, a, auto=True)
            print(f"agendamento id={i} acao={a!r}", flush=True)
        except Refuse as e:
            if e.out["error"] == "stackbusy" and now < until:
                continue
            print(f"agendamento id={i} acao={a!r} recusado={e.out['error']}", flush=True)
        waiting.pop(i)
    return now


def poll_agenda():
    waiting = {}
    try:
        last = saved = float(json.loads(AGENDA_FILE.read_text())["last"])
    except (OSError, ValueError, KeyError, TypeError):
        last = saved = time.time()
    while True:
        try:
            last = agenda_tick(waiting, last, time.time())
            if int(last) // 60 != int(saved) // 60 and any(s.get("sched") for s in stacks):
                write_private(AGENDA_FILE, {"last": last})
                saved = last
        except Exception as e:
            print("agendamentos:", repr(e), file=sys.stderr, flush=True)
        time.sleep(5 if waiting else 60.2 - time.time() % 60)


# Horários da máquina inteira: mesmas regras dos agendamentos, uma lista por máquina. Quando um desligamento bate com o agendamento de
# um container dela (reiniciar conta igual), a máquina tem prioridade, a não ser que o dono tenha escolhido ceder a vez ("yield"). Em qualquer caso ela não
# desliga nos primeiros "hold" minutos depois de ligar ou de um agendamento ligar algo nela. "near" é a distância que conta como conflito.
MACHINES_FILE = SETTINGS / "maquinas.json"      # {"101": {"on", "rules", "yield", "hold", "near"}}
MACHINES_DAY = DATA / "agenda-maquinas.json"    # até que minuto os horários já foram olhados, o que está esperando e o último resultado
MAX_WAIT = 240          # minutos
# Ligar de qualquer estado, ou só se a VM estiver desligada, hibernada (RAM no disco) ou suspensa (congelada na RAM).
UPS = ("start", "startoff", "startdisk", "startram")
DOWNS = ("stop", "hibernate", "suspend")
MACHINE_ACTS = (*UPS, *DOWNS, "reboot")
VM_ACTS = {*UPS[1:], "hibernate", "suspend"}
WEEK_MIN = 7 * 1440
try:
    machines = {int(k): v for k, v in json.loads(MACHINES_FILE.read_text()).items()}
except FileNotFoundError:
    machines = {}
machine_wait = {}       # id -> {"action", "since", "until", "why"}
machine_last = {}       # id -> {"action", "time", "error"}
APT_OFF = '[ "$(id -u)" = 0 ] || { echo root >&2; exit 1; }; setsid sh -c "sleep 2; systemctl poweroff || poweroff" >/dev/null 2>&1 </dev/null &'


def clean_machine(i, d, code="machine"):
    if not (isinstance(d, dict) and type(d.get("on")) is bool and type(d.get("yield")) is bool and all(type(d.get(k)) is int and 0 <= d[k] <= MAX_WAIT for k in ("hold", "near"))):
        raise Refuse(code)
    try:
        rules = clean_rules(d.get("rules"), code, MACHINE_ACTS)
    except Refuse:
        clean_rules(d.get("rules"), acts=MACHINE_ACTS)   # duas ações no mesmo minuto: diz qual
        raise
    if i >= EXT and any(r["action"] in UPS for r in rules):
        raise Refuse("remotestart")   # desligada, ela não ouve o SSH
    return {"on": d["on"], "rules": rules, "yield": d["yield"], "hold": d["hold"], "near": d["near"]}


def week_minutes(rules, action):
    return sorted({x * 1440 + int(r["at"][:2]) * 60 + int(r["at"][3:]) for r in rules if r["action"] == action for x in r["days"]})


def on_machine(vmid, groups=None):
    """Os agendamentos de containers e serviços que valem e têm algo nesta máquina."""
    return [s for s in (stacks if groups is None else groups) if s.get("sched") and s["on"] and any(x["vmid"] == vmid for x in s["items"])]


def clashes(vmid, m, groups=None):
    """Onde os horários da máquina brigam entre si ou com os dos containers dela."""
    if not m["on"]:
        return []
    ups, downs = (sorted(x for a in l for x in week_minutes(m["rules"], a)) for l in (UPS, DOWNS))
    does, out = {x: a for a in (*DOWNS, "reboot") for x in week_minutes(m["rules"], a)}, {}
    hhmm = lambda x: "%02d:%02d" % divmod(x % 1440, 60)
    apart = lambda a, b: min((a - b) % WEEK_MIN, (b - a) % WEEK_MIN)

    def add(kind, stack, at, other):
        out.setdefault((kind, stack, hhmm(at), hhmm(other), does[at]), {"kind": kind, "stack": stack, "action": does[at], "at": hhmm(at), "other": hhmm(other), "days": []})["days"].append(at // 1440)
    for a in downs:
        for b in ups:
            if apart(a, b) <= m["near"]:
                add("own", None, a, b)
    for s in on_machine(vmid, groups):
        for b in week_minutes(s["rules"], "start"):
            close = [a for a in downs if apart(a, b) <= m["near"]]
            for a in close:
                add("near", s["name"], a, b)
            for a in week_minutes(m["rules"], "reboot"):
                if apart(a, b) <= m["near"]:
                    add("near", s["name"], a, b)
            if not close and downs and ups:
                off, up = max(downs, key=lambda a: -((b - a) % WEEK_MIN)), min((u - b) % WEEK_MIN for u in ups)
                if min((b - u) % WEEK_MIN for u in ups) > (b - off) % WEEK_MIN and up > AGENDA_WAIT // 60:
                    add("off", s["name"], off, b)
    return list(out.values())


def last_rule(s, now):
    """A última regra que valeu: (há quantos minutos, ação), ou None."""
    t = time.localtime(now)
    m = t.tm_wday * 1440 + t.tm_hour * 60 + t.tm_min
    return min([((m - x) % WEEK_MIN, a) for a in ("start", "stop") for x in week_minutes(s["rules"], a)], default=None)


def why_wait(vmid, m, up, now):
    """Por que ainda não desligar: "hold" (ligou há pouco), "yield" (containers no horário deles) ou None."""
    fired = [(s, last_rule(s, now)) for s in on_machine(vmid)]
    done = machine_last.get(vmid) or {}   # uma VM retomada mantém o tempo ligada de antes
    if done.get("action") in UPS and not done["error"] and not done.get("same") and 0 <= now - done["time"] < m["hold"] * 60:
        return "hold"
    if up < m["hold"] * 60 or any(l and l[1] == "start" and l[0] < m["hold"] for _, l in fired):
        return "hold"
    if any(j["running"] and j["action"] == "start" and s["id"] == k for k, j in list(jobs.items()) for s, _ in fired):
        return "hold"
    if m["yield"]:
        t = time.localtime(now)
        here = t.tm_wday * 1440 + t.tm_hour * 60 + t.tm_min
        for s, l in fired:
            if l and l[1] == "start" and week_minutes(s["rules"], "stop"):   # sem horário de desligar, esperar não teria fim
                return "yield"
            if any(0 < (x - here) % WEEK_MIN <= m["near"] for x in week_minutes(s["rules"], "start")):
                return "yield"
    return None


def machine_do(i, action):
    if i >= EXT:
        r = in_apt(i, APT_REBOOT if action == "reboot" else APT_OFF, timeout=20)
        if r.returncode:
            raise Refuse("proxmox", detail=(r.stderr.strip() or str(r.returncode))[:200])
    elif i in slow:
        raise Refuse("working")
    elif action in UPS:
        if action != "start":
            cur = pve("GET", f"/nodes/{NODE}/qemu/{i}/status/current")
            state_ = ("running" if cur.get("qmpstatus", "running") == "running" else "startram") if cur["status"] == "running" else "startdisk" if cur.get("lock") == "suspended" else "startoff"
            if state_ != action:
                raise Refuse("notstate")
        guest_action(i, "start")
    elif action in ("hibernate", "suspend"):
        guest_action(i, action)
    elif usual(i) and len(boxes.get(i, [])) + sum(x["kind"] == "docker" and x["on"] for x in inner.get(i, {}).get("items", [])) > 1:
        slow_stop(i, "reboot" if action == "reboot" else "shutdown", usual(i)["id"])
    else:
        guest_action(i, "reboot" if action == "reboot" else "shutdown")


def machines_tick(last, now):
    """Uma olhada nos horários das máquinas. Devolve o novo `last`."""
    if now < last:
        return now
    with lock:
        cur = dict(machines)
    for i, a in due_rules([{**m, "id": i, "sched": True} for i, m in cur.items()], last, now).items():
        machine_wait[i] = {"action": a, "since": now, "until": now + LATE, "why": None}
    cards = {g["id"]: g for g in state["guests"] + server_cards()}
    for i, w in list(machine_wait.items()):
        m, g = cur.get(i), cards.get(i)
        if not m or not m["on"] or now - w["since"] > 86400:
            machine_wait.pop(i, None)
            continue
        if i < EXT and (not state["updated"] or state["updated"] < w["since"]) and now < w["since"] + 60:
            wake.set()      # sem ninguém olhando a página, a leitura das máquinas está parada
            poke.set()
            continue
        error, same = None, False
        if not g:
            error = "noguest"
        elif w["action"] not in UPS and g["status"] == "running":
            if "boot" not in w:   # a leitura de uma máquina remota pode ser antiga; a deste Proxmox acabou de ser feita
                w["boot"] = (state["updated"] if i < EXT else now) - (g.get("uptime") or 0)
            w["why"] = why_wait(i, m, now - w["boot"], now)
            if w["why"]:
                w["until"] = now + LATE   # o prazo para conseguir desligar só conta depois da espera
                continue
        if not error:
            try:
                machine_do(i, w["action"])
            except Refuse as e:
                error = e.out["error"]
                if error in ("locked", "working") and now < w["until"]:
                    w["why"] = "busy"
                    continue
                same = error in ("running", "stopped", "notstate") or error == "paused" and w["action"] == "suspend"   # já está como pedido
                error = None if same else error
            except Exception as e:
                if now < w["until"]:
                    w["why"] = "busy"
                    continue
                error = "timeout" if isinstance(e, subprocess.TimeoutExpired) else "proxmox"
        machine_last[i] = {"action": w["action"], "time": now, "error": error, "same": same}
        machine_wait.pop(i, None)
        print(f"horário da máquina id={i} acao={w['action']!r} resultado={error or ('nada a fazer' if same else 'ok')}", flush=True)
        wake.set()
    return now


def poll_machines():
    try:
        d = json.loads(MACHINES_DAY.read_text())
        last = float(d["last"])
        machine_wait.update({int(k): v for k, v in d["wait"].items()})
        machine_last.update({int(k): v for k, v in d["done"].items()})
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        last = time.time()
    kept = None
    while True:
        try:
            last = machines_tick(last, time.time())
            now = {"last": int(last) // 60 * 60, "wait": machine_wait, "done": machine_last}
            if machines and json.dumps(now) != kept:
                write_private(MACHINES_DAY, now)
                kept = json.dumps(now)
        except Exception as e:
            print("horários das máquinas:", repr(e), file=sys.stderr, flush=True)
        time.sleep(5 if any(w["why"] is None for w in machine_wait.values()) else 60.2 - time.time() % 60)


def save_machine(user, d):
    """Guarda os horários de uma máquina. Com "check", só diz os conflitos."""
    global machines
    i = d.get("id")
    if type(i) is not int or i not in {g["id"] for g in state["guests"]} | set(servers):
        raise Refuse("noguest")
    if i >= EXT:
        require(user, "inside")
    m = clean_machine(i, d)
    acts = {r["action"] for r in m["rules"]}
    if acts & VM_ACTS and not is_vm(i):
        raise Refuse("vmonly")
    if "hibernate" in acts and not can_hibernate(i):
        raise Refuse("nohibernate")
    if d.get("check"):
        return {"ok": True, "clashes": clashes(i, m)}
    with lock:
        new = {k: v for k, v in machines.items() if k != i}
        if m["rules"]:
            new[i] = m
        write_private(MACHINES_FILE, {str(k): v for k, v in new.items()})
        machines = new
        machine_wait.pop(i, None)
    print(f"acao usuario={user!r} vmid={i} acao='horários da máquina' regras={len(m['rules'])} valendo={m['on']}", flush=True)
    return {"ok": True, "clashes": clashes(i, m)}


def machine_info(i):
    m = machines.get(i)
    if not m:
        return None
    w = machine_wait.get(i)
    return {**m, "next": next_rule(m, time.time()), "wait": {"action": w["action"], "why": w["why"]} if w else None, "last": machine_last.get(i), "clashes": clashes(i, m)}


def stack_action(path, d):
    """Cria, altera ou apaga uma stack. Só mexe no grupo, nunca nos containers e serviços."""
    global stacks
    with lock:
        cur = {x["id"]: x for x in stacks}
        i = d.get("id")
        if i is not None and (not isinstance(i, str) or i not in cur):
            raise Refuse("nostack")
        if i in jobs and jobs[i]["running"]:
            raise Refuse("stackbusy")
        if path.endswith("/ordem"):
            ids = d.get("ids")
            if not isinstance(ids, list) or not all(isinstance(x, str) for x in ids):
                raise Refuse("invalid")
            ids = [x for x in dict.fromkeys(ids) if x in cur]
            cur = {x: cur[x] for x in [*ids, *(x for x in cur if x not in ids)]}
        elif path.endswith("/apagar"):
            if i is None:
                raise Refuse("nostack")
            del cur[i]
            jobs.pop(i, None)
        else:
            i = i or "s-" + secrets.token_hex(6)
            old = cur.get(i, {})   # o tipo não muda depois de criada; quem só mexe nos itens não precisa mandar os horários
            new = clean_stack({**{k: old[k] for k in ("on", "rules") if k in old}, **d, **({"sched": old.get("sched", False)} if old else {})}, i)
            # a tela não mostra o que sumiu há pouco; salvar não pode apagá-lo antes da hora
            new["items"] += [x for x in cur.get(i, {}).get("items", []) if is_gone(x["vmid"], x["kind"], x["name"]) and x not in new["items"]]
            one_schedule([*(x for x in cur.values() if x["id"] != i), new])
            cur[i] = new
            if len(cur) > MAX_STACKS:
                raise Refuse("stacklimit", max=MAX_STACKS)
        write_private(STACKS_FILE, list(cur.values()))
        stacks = list(cur.values())
    mine = [s for s in stacks if s["id"] == i]
    return {"ok": True, "id": i, "clashes": [{"vmid": k, **c} for k, m in machines.items() for c in clashes(k, m, mine) if c["stack"]]}


def item_status(i, guests):
    """Estado de um item da stack, mesmo que o serviço não apareça no cartão do CT."""
    g = guests.get(i["vmid"])
    out = {**i, "guest": g["name"] if g else None, "on": False, "bad": False}
    if not g or g["status"] != "running":
        return {**out, "st": "guestoff" if g else "gone"}
    if i["vmid"] not in inner:
        return {**out, "st": "reading"}
    if i["kind"] == "docker":
        c = next((c for c in inner[i["vmid"]]["items"] if c["kind"] == "docker" and c["name"] == i["name"]), None)
        return {**out, **c} if c else {**out, "st": "gone"}
    return {**out, **service_item(i["name"], *units_now.get(i["vmid"], {}).get(i["name"], ("", "inactive", "dead")))}


# App View: endereços que o usuário escolheu entre as portas web dos containers, ou escreveu: os de um serviço ("vmid" e "service") e os avulsos (só o endereço), em grupos dele. O nome e o endereço são dele; o container só diz o estado.
APPS_FILE = SETTINGS / "apps.json"   # {"groups": [{"id","name"}], "apps": [{"id","name","url","more": [outros endereços],"vmid","container","port","service","group"}]}, na ordem da tela
MAX_APPS, MAX_GROUPS, MAX_URLS = 200, 50, 10
NO_APPS = {"groups": [], "apps": []}
try:
    apps = json.loads(APPS_FILE.read_text())
except FileNotFoundError:
    apps = NO_APPS


def clean_url(x, code="appurl"):
    """Só http e https, com um endereço de verdade e sem senha dentro. Sem o começo, vale http://."""
    x = x.strip() if isinstance(x, str) else ""
    if x and "://" not in x:
        x = "http://" + x
    try:
        u = urlsplit(x)
        ok = u.scheme in ("http", "https") and u.hostname and "@" not in u.netloc and (u.port is None or u.port > 0)
    except ValueError:
        ok = False
    if not ok or len(x) > 500 or re.search(r"[\s<>\"'`\\\x00-\x1f\x7f]", x):
        raise Refuse(code)
    return x


def app_name(d, code):
    name = d.get("name") if isinstance(d, dict) else None
    if not isinstance(name, str) or not 0 < len(name.strip()) <= 60:
        raise Refuse(code)
    return name.strip()


def clean_app(d, aid, groups, code="app"):
    name = app_name(d, code)
    vmid, box, port, unit = (d.get(k) for k in ("vmid", "container", "port", "service"))
    ok = type(vmid) is int and 0 < vmid < 2 * EXT
    if unit is not None:
        ok = ok and box is port is None and isinstance(unit, str) and UNIT_RE.fullmatch(unit)
    elif (vmid, box, port) == (None, None, None):
        ok = True
    else:
        ok = ok and isinstance(box, str) and NAME_RE.fullmatch(box) and type(port) is int and 0 < port < 65536
    if not ok or d.get("group") is not None and d["group"] not in groups:
        raise Refuse(code)
    bad = "appurl" if code == "app" else code
    url, more = clean_url(d.get("url"), bad), d.get("more", [])
    if not isinstance(more, list) or len(more) >= MAX_URLS:
        raise Refuse(code)
    more = [u for u in dict.fromkeys(clean_url(x, bad) for x in more) if u != url]
    return {"id": aid, "name": name, "url": url, "more": more, **{k: d.get(k) for k in ("vmid", "container", "port", "service", "group")}}


def spot(a):
    return (a["vmid"], a["container"] or "/" + a["service"], a["port"]) if a["vmid"] else a["id"]


def clean_apps(d, code="setfile"):
    """O conteúdo inteiro, como vem de um arquivo de ajustes."""
    if not isinstance(d, dict) or not all(isinstance(l, list) and all(isinstance(x, dict) and isinstance(x.get("id"), str) and re.fullmatch(k + "-[0-9a-f]{12}", x["id"]) for x in l)
                                          for k, l in (("g", d.get("groups")), ("a", d.get("apps")))):
        raise Refuse(code)
    groups = {x["id"]: {"id": x["id"], "name": app_name(x, code)} for x in d["groups"]}
    return {"groups": list(groups.values()), "apps": list({x["id"]: clean_app(x, x["id"], groups, code) for x in d["apps"]}.values())}


def fits(d):
    """Cada porta de um container e cada serviço entram uma vez só."""
    if len({*map(spot, d["apps"])}) < len(d["apps"]):
        raise Refuse("appdup")
    if len(d["apps"]) > MAX_APPS or len(d["groups"]) > MAX_GROUPS:
        raise Refuse("applimit", max=MAX_APPS, groups=MAX_GROUPS)
    return d


def app_action(path, d):
    """Cria, altera, apaga ou ordena os itens e grupos da App View. Nunca mexe nos containers."""
    global apps
    with lock:
        groups, cur, i = {g["id"]: g for g in apps["groups"]}, {a["id"]: a for a in apps["apps"]}, d.get("id")
        group = "/grupo" in path
        if i is not None and (not isinstance(i, str) or i not in (groups if group else cur)):
            raise Refuse("noapp")
        if path.endswith("/apagar") and i is None:
            raise Refuse("noapp")
        if path.endswith("/ordem"):   # {"layout": [[id do grupo ou null, [ids dos itens]], ...]}: o que faltar fica no fim, onde estava
            l = d.get("layout")
            if not isinstance(l, list) or not all(isinstance(x, list) and len(x) == 2 and (x[0] is None or isinstance(x[0], str)) and isinstance(x[1], list) and all(isinstance(a, str) for a in x[1]) for x in l):
                raise Refuse("invalid")
            l = [x for x in l if x[0] is None or x[0] in groups]
            groups = {g: groups[g] for g in dict.fromkeys([*(x[0] for x in l if x[0]), *groups])}
            put = {a: {**cur[a], "group": g} for g, ids in l for a in ids if a in cur}
            cur = {**put, **{a: x for a, x in cur.items() if a not in put}}
        elif group and path.endswith("/apagar"):   # os itens ficam, fora de grupo
            del groups[i]
            cur = {a: {**x, "group": None} if x["group"] == i else x for a, x in cur.items()}
        elif group:
            i = i or "g-" + secrets.token_hex(6)
            groups[i] = {"id": i, "name": app_name(d, "app")}
        elif path.endswith("/apagar"):
            del cur[i]
        else:
            i = i or "a-" + secrets.token_hex(6)
            cur[i] = clean_app({**cur.get(i, {}), **d}, i, groups)
        new = fits({"groups": list(groups.values()), "apps": list(cur.values())})
        write_private(APPS_FILE, new)
        apps = new
    return {"ok": True, "id": i}


# Portas de um container. $1 = nome. Só o que é de rede sai do `docker inspect`: as variáveis de ambiente dele podem ter senhas.
READ_PORTS = r"""
f='{{json .State.Running}}|{{.HostConfig.NetworkMode}}|{{json .Config.ExposedPorts}}|{{json .HostConfig.PortBindings}}|{{json .NetworkSettings.Ports}}|{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}'
x=$(docker inspect --type container --format "$f" "$1") || exit 1
echo "C|$x"
m=$(docker inspect --type container --format '{{.HostConfig.NetworkMode}}' "$1")
case $m in container:*) x=$(docker inspect --type container --format "$f" "${m#container:}") && echo "N|$x"; m=$(docker inspect --type container --format '{{.HostConfig.NetworkMode}}' "${m#container:}");; esac
if [ "$m" = host ]; then
  docker top "$1" -eo pid 2>/dev/null | sed -n 's/^ *\([0-9][0-9]*\) *$/P|\1/p'
  ss -Hlntup 2>/dev/null | sed 's/^/S|/'
fi
a=$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p'); [ -z "$a" ] || echo "A|$a"
ss -Hlnt 2>/dev/null | awk '{print "L|" $4}' | sort -u
"""
# O mesmo para um serviço do sistema, no formato de um container que usa a rede da máquina. $1 = unidade
UNIT_PORTS = r"""
s=false; [ "$(systemctl is-active -- "$1")" = active ] && s=true
echo "C|$s|host|null|null|null|||"
g=$(systemctl show -p ControlGroup --value -- "$1")
if [ -n "$g" ] && [ "$g" != / ]; then
  for d in /sys/fs/cgroup /sys/fs/cgroup/systemd /sys/fs/cgroup/unified; do [ -d "$d$g" ] && find "$d$g" -name cgroup.procs -exec cat {} + 2>/dev/null; done | sort -u | sed 's/^/P|/'
  ss -Hlntup 2>/dev/null | sed 's/^/S|/'
fi
a=$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p'); [ -z "$a" ] || echo "A|$a"
ss -Hlnt 2>/dev/null | awk '{print "L|" $4}' | sort -u
"""
# Diz se quem atende numa porta fala HTTP ou HTTPS, sem saber que programa é: primeiro tenta o aperto de mão do TLS, depois um GET
# simples. O mesmo código roda aqui e, para as portas que só abrem dentro de um CT, na rede dele.
LOOK_WEB = r"""
import json, re, socket, ssl, sys, warnings
from concurrent.futures import ThreadPoolExecutor
warnings.simplefilter("ignore")
def web_kind(host, port, name=None, wait=2.5, seen=None):
    def ask(s):
        s.sendall(f"GET / HTTP/1.1\r\nHost: {name or host}\r\nUser-Agent: port-check\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode())
        got = b""
        while len(got) < 5 or seen is not None and len(got) < 32768 and not (b"\r\n\r\n" in got and (got[9:10] == b"3" or b"</title" in got.lower())):
            x = s.recv(2048)
            if not x:
                break
            got += x
        if seen is not None:   # status, where it sends to, and title, to tell one site from another
            title = re.search(rb"<title[^>]*>([^<]*)", got, re.I)
            head = got.split(b"\r\n\r\n")[0].decode("latin-1").replace(name or host, "*").split("\r\n")
            seen[:] = [head[0].split(" ")[1:2], [l.split(":", 1)[1].strip() for l in head if l.lower().startswith("location:")], (title[1] if title else b"").decode("utf-8", "replace").strip()]
        return got.startswith(b"HTTP/")
    try:
        s = socket.create_connection((host, port), wait)
    except OSError:
        return "closed"
    tls = False
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE   # nothing private is sent, and self-signed certificates are common
    with s:
        try:
            with c.wrap_socket(s, server_hostname=name) as t:
                tls = True
                if ask(t):
                    return "https"
        except ssl.SSLError as e:
            tls = tls or "ALERT" in (e.reason or "")   # it speaks TLS, but refused this greeting
        except OSError:
            pass
    try:
        with socket.create_connection((host, port), wait) as s:
            if ask(s):
                return "https" if tls else "http"
    except OSError:
        pass
    return "other"
def web_sight(host, port, name):
    # what a site looks like from outside: [status, path it sends to, title], or None when that says nothing about it
    seen = []
    if web_kind(host, port, name, seen=seen) not in ("http", "https") or not seen or not seen[0]:
        return None
    path = re.sub(r"^\w+://[^/]*", "", seen[1][0]) if seen[1] else ""
    return [seen[0][0], path, seen[2]] if path.strip("/") or seen[0][0] == "200" and seen[2] else None
def web_kinds(l):
    with ThreadPoolExecutor(16) as ex:
        return list(ex.map(lambda x: web_kind(*x), l))
"""
_web = {}
exec(LOOK_WEB, _web)
web_kind, web_sight = _web["web_kind"], _web["web_sight"]
# O mesmo exame por curl, dentro de uma VM ou máquina remota. $@ = endereço:porta
CURL_WEB = r"""
command -v curl >/dev/null 2>&1 || { echo NOCURL; exit; }
for a in "$@"; do (
  try() { [ "$(curl -gsk --noproxy '*' --connect-timeout 2 -m 4 -o /dev/null -w '%{http_code}' "$1://$a/" 2>/dev/null)" != 000 ]; }
  if try https; then echo "$a|https"; elif try http; then echo "$a|http"; else echo "$a|other"; fi ) & done; wait
"""
WILD = ("", "0.0.0.0", "::", "*")


def port_rows(text):
    """Saída da READ_PORTS -> (ligado, portas, IP da máquina, nomes do Compose). Uma linha por porta: {"port","proto","host","ip","scope"}"""
    info, net, pids, socks, addr = None, None, set(), [], None
    for l in text.splitlines():
        k, _, v = l.partition("|")
        if k in ("C", "N"):
            f = v.split("|")
            if len(f) == 8:
                net = f
                info = info or f
        elif k == "P":
            pids.add(v)
        elif k == "S":
            socks.append(v)
        elif k == "A":
            addr = v
    if not info:
        raise Refuse("inner", detail="docker inspect")
    on, rows = info[0] == "true", {}
    bound, own = json.loads(net[3]) or {}, json.loads(net[4]) or {}
    inside = next((x for x in net[5].split() if re.fullmatch(r"[\d.]+|[0-9a-f:]*:[0-9a-f:]+", x)), None)

    def add(port, proto, host, ip, scope):
        old = rows.get((port, proto, host))
        rank = ("inside", "local", "lan")
        if not old or rank.index(scope) > rank.index(old["scope"]):   # 0.0.0.0 e :: são a mesma porta
            rows[port, proto, host] = {"port": port, "proto": proto, "host": host, "ip": ip, "scope": scope}
    for key in {**(json.loads(net[2]) or {}), **bound, **own}:
        port, _, proto = key.partition("/")
        if net[1] == "host" or not port.isdigit():
            continue
        at = [x for x in own.get(key) or bound.get(key) or [] if str(x.get("HostPort", "")).isdigit()]
        for x in at:
            ip = x.get("HostIp") or ""
            add(int(port), proto, int(x["HostPort"]), None if ip in WILD else ip, "local" if ip.startswith("127.") or ip == "::1" else "lan")
        if not at:
            add(int(port), proto, None, inside, "inside")
    for l in socks:
        f = l.split()
        if len(f) < 6 or not pids & set(re.findall(r"pid=(\d+)", l)):
            continue
        ip, _, port = f[4].rpartition(":")
        ip = ip.strip("[]").split("%")[0]
        if port.isdigit():
            add(int(port), "udp" if f[0] == "udp" else "tcp", int(port), None if ip in WILD else ip, "local" if ip.startswith("127.") or ip == "::1" else "lan")
    return on, sorted(rows.values(), key=lambda r: (r["scope"] == "inside", r["host"] or r["port"], r["proto"])), addr, [x for x in info[6:] if x and x != "<no value>"]


def look_inside(vmid, func, *args):
    """Chama uma função da LOOK_WEB na rede de um CT. None = não deu."""
    pid = subprocess.run(["lxc-info", "-n", str(vmid), "-pH"], capture_output=True, text=True, timeout=10).stdout.strip()
    if not pid.isdigit():
        return None
    r = subprocess.run(["nsenter", "-t", pid, "-n", sys.executable, "-I", "-c", LOOK_WEB + f"print(json.dumps({func}(*json.loads(sys.argv[1]))))", json.dumps(args)],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    if r.returncode:
        print("portas:", r.stderr.strip()[-300:], file=sys.stderr, flush=True)
        return None
    return json.loads(r.stdout)


def proxy_port(vmid, x, name, ip, ports):
    """Em que porta da máquina um proxy entrega a porta `x` do container: a que responde a `name` como o próprio container responde
    ou, se nenhuma, a de mesmo número. Devolve o endereço ou None."""
    def ask(port):
        return web_sight(ip, port, name)
    own = look_inside(vmid, "web_sight", x["ip"] or "127.0.0.1", x["port"] if x["scope"] == "inside" else x["host"], name) if vmid < EXT and not is_vm(vmid) else None
    same = []
    if own and ports:
        with ThreadPoolExecutor(16) as ex:
            same = [n for n, s in zip(ports, ex.map(ask, ports)) if s == own]
    port = same[0] if len(same) == 1 else x["port"] if x["port"] in ports and x["port"] not in (80, 443) else None
    k = web_kind(ip, port, name) if port else None
    return f"{k}://{name}:{port}" if k in ("http", "https") else None


def check_ports(vmid, rows):
    """Põe em cada porta TCP o que atende nela: http, https, other ou closed. None = não deu para testar."""
    todo = [r for r in rows if r["proto"] == "tcp" and (r["scope"] != "inside" or r["ip"])]
    at = [(r["ip"] or "127.0.0.1", r["port"] if r["scope"] == "inside" else r["host"]) for r in todo]
    if not todo:
        return
    if vmid < EXT and not is_vm(vmid):
        kinds = look_inside(vmid, "web_kinds", at)
        if kinds is None:
            return
    else:
        name = lambda x: f"[{x[0]}]:{x[1]}" if ":" in x[0] else "%s:%s" % x
        got = dict(l.rsplit("|", 1) for l in run(vmid, "sh", "-c", CURL_WEB, "sh", *map(name, at), timeout=40).stdout.splitlines() if "|" in l)
        kinds = [got.get(name(x)) for x in at]
    for r, k in zip(todo, kinds):
        r["kind"] = k


# Pergunta ao DNS que a própria máquina usa, sem o /etc/hosts dela: o navegador não o conhece. $@ = nomes ou IPs
ASK_DNS = r"""
command -v getent >/dev/null 2>&1 || { echo NOGETENT; exit; }
o="-s dns"; getent $o hosts 127.0.0.1 >/dev/null 2>&1; [ $? -le 2 ] || o=
for n in "$@"; do ( case $n in *[!0-9.]*) q=ahostsv4;; *) q=hosts;; esac
  getent $o $q "$n" 2>/dev/null | awk -v n="$n" -v q=$q '{print n "|" (q == "hosts" ? $2 : $1)}' | sort -u ) & done; wait
"""


def ask_dns(vmid, names):
    """{nome ou IP: {respostas}} pelo DNS da máquina `vmid`; se ela não tem como perguntar, pelo do host do painel."""
    out = {n: set() for n in names}
    lines = run(vmid, "sh", "-c", ASK_DNS, "sh", *names, timeout=25).stdout.splitlines() if names else []
    if "NOGETENT" in lines:
        for n in names:
            try:
                out[n] = {socket.gethostbyaddr(n)[0]} if re.fullmatch(r"[\d.]+", n) else addresses(n) - {n}
            except (OSError, UnicodeError):
                pass
        return out
    for l in lines:
        n, _, v = l.partition("|")
        if n in out and v:
            out[n].add(v.rstrip(".").lower())
    return out


def web_names(vmid, words, ips, host=()):
    """Endereços com nome para um container: o DNS da máquina diz o nome do IP dela, e `nome-do-container.domínio` costuma ser o do
    proxy reverso. Só entram os que respondem. Devolve (nome da máquina ou None,
    [nomes que levam à máquina], [endereços que respondem]). `host` = nomes prováveis da própria máquina: valem se o DNS os leva a ela."""
    ptr = [n for v in ask_dns(vmid, ips).values() for n in sorted(v) if re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+", n) and not re.fullmatch(r"[\d.]+", n)]
    domains = dict.fromkeys(h.split(".", 1)[1] for h in (HOST, *ptr) if h.count(".") > 1 and not re.fullmatch(r"[\d.]+", h))
    probe = {d: f"{secrets.token_hex(6)}.{d}" for d in domains}
    names = [f"{w}.{d}" for d in domains for w in words if f"{w}.{d}" != HOST]
    box = [f"{w}.{d}" for d in domains for w in host if f"{w}.{d}" != HOST]
    got = ask_dns(vmid, [*dict.fromkeys([*ptr, *probe.values(), *names, *box])])
    own = next((n for n in ptr if got[n] & set(ips)), None)   # um nome que não leva de volta à máquina não serve
    # domínio que responde igual a qualquer nome: a resposta não prova nada
    tries = [n for n in names if got[n] and got[n] != got[probe[n.split(".", 1)[1]]]]

    def look(n):
        """Só vale o nome que o proxy conhece: se um nome inventado recebe a mesma resposta, é o site padrão dele."""
        ip, bogus = sorted(got[n])[0], probe[n.split(".", 1)[1]]
        for k, port in (("https", 443), ("http", 80)):
            a, b = [], []
            if web_kind(ip, port, n, seen=a) == k and (web_kind(ip, port, bogus, seen=b) != k or a != b):
                return f"{k}://{n}:{port}"
    known = [n for n in tries if got[n] & set(ips)] or [n for n in box if got[n] & set(ips) and got[n] != got[probe[n.split(".", 1)[1]]]][:1]
    if not tries:
        return own, known, []
    with ThreadPoolExecutor(8) as ex:
        return own, known, [u for u in ex.map(look, tries) if u]


# Um proxy reverso instalado na própria máquina sabe que nome leva a cada porta local. O texto pode ter senhas: só `proxy_sites` o lê.
READ_PROXY = r"""PATH=$PATH:/usr/sbin:/sbin:/usr/local/sbin; command -v nginx >/dev/null 2>&1 && nginx -T 2>/dev/null"""


def proxy_sites(text):
    """Configuração do nginx -> [{"names", "listen": [(porta, tls)], "to": [(caminho, host, porta)]}], só o que é preciso para achar endereços."""
    stack, words, sites, pools, tls = [], [], [], {}, False
    for q, w in re.findall(r"""#[^\n]*|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|((?:\$\{\w+\}|[^\s;{}"'])+|[;{}])""", text):
        w = q[1:-1] if q else w
        if not w and not q:
            continue   # comentário
        if q or w not in (";", "{", "}"):
            words.append(w)
            continue
        site = next((b[1] for b in reversed(stack) if b[0] == "server"), None)
        if w == "{":
            block = words[0] if words else ""
            if block == "server":
                site = {"names": [], "listen": [], "to": [], "vars": {}}
                sites.append(site)
            stack.append((block, site if block == "server" else words[1:]))
        elif w == "}":
            if stack:
                stack.pop()
        elif words:
            k, v = words[0], words[1:]
            if stack and stack[-1][0] == "upstream" and k == "server" and v:
                pools.setdefault((stack[-1][1] or [""])[0], []).append(v[0])
            elif site and k == "server_name":
                site["names"] += [n.lower() for n in v if re.fullmatch(r"[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+", n) and not re.fullmatch(r"[\d.]+", n)]
            elif site and k == "listen" and v and not v[0].startswith(("unix:", "127.", "[::1]", "localhost")):
                port = v[0].rpartition(":")[2]
                site["listen"].append((int(port) if port.isdigit() else 80, "ssl" in v[1:]))
            elif site and k == "set" and len(v) == 2:
                site["vars"][v[0]] = v[1]
            elif site and k == "proxy_pass" and v:
                at = next((b[1] for b in reversed(stack) if b[0] == "location"), ["/"])
                path = at[-1] if len(at) == 1 or at[0] in ("=", "^~") else "/"
                site["to"].append((path if path.startswith("/") else "/", v[0]))
        words = []
    for s in sites:
        to = []
        for path, x in s["to"]:
            for n in sorted(s["vars"], key=len, reverse=True):
                x = x.replace(n, s["vars"][n])
            m = re.match(r"(https?)://(\[[^\]]+\]|[^:/]+)(?::(\d+))?", x)
            for h in pools.get(m[2], [m[2] + (":" + m[3] if m[3] else "")]) if m else []:
                host, _, port = h.rpartition(":") if re.search(r":\d+$", h) else (h, "", "443" if m[1] == "https" and m[2] not in pools else "80")
                to.append((path, host.strip("[]"), int(port)))
        s["to"] = to
        s["listen"] = s["listen"] or [(80, False)]
        del s["vars"]
    return sites


def proxied(sites, x, addr):
    """Os endereços com nome que levam à porta `x`: ela é do proxy, ou ele entrega nela."""
    home, out = {"localhost", "127.0.0.1", "::1", "0.0.0.0", addr, x["ip"]}, []
    for s in sites:
        mine = [l for l in s["listen"] if l[0] == x["host"]] if x["scope"] == "lan" else []
        paths = ["/"] if mine else [p for p, h, n in s["to"] if n == x["host"] and h in home]
        if not paths:
            continue
        ways = mine or [l for l in s["listen"] if l[1]] or s["listen"]
        path = "/" if "/" in paths else min(paths, key=len)
        out += [f"{'https' if tls else 'http'}://{n}:{port}{path if path != '/' else ''}" for n in s["names"] for port, tls in ways]
    return list(dict.fromkeys(out))


def container_ports(vmid, name, kind="docker"):
    """Todas as portas de um container ou de um serviço, com o que atende em cada uma e os endereços sugeridos para as que são web."""
    if vmid not in inner or not (NAME_RE if kind == "docker" else UNIT_RE).fullmatch(name) or name not in {i["name"] for i in inner[vmid]["items"] if i["kind"] == kind}:
        raise Refuse("nocontainer" if kind == "docker" else "noservice")
    r = run(vmid, "sh", "-c", READ_PORTS if kind == "docker" else UNIT_PORTS, "sh", name if kind == "docker" else name + ".service", timeout=25)
    if r.returncode and not r.stdout:
        raise Refuse("vanished" if GONE_RE.search(r.stderr) else "docker", **({"name": name} if GONE_RE.search(r.stderr) else {"detail": (r.stderr.strip() or "?")[:300]}))
    on, rows, addr, project = port_rows(r.stdout)
    for x in rows:
        x["kind"] = None
    if on:
        check_ports(vmid, rows)
    g = next((g for g in state["guests"] if g["id"] == vmid), {})
    addr = servers[vmid]["host"] if vmid in servers else g.get("ip") or addr
    web = [x for x in rows if x["kind"] in ("http", "https")]
    if web:
        base = name.lower()
        others = {i["name"].lower() for i in inner[vmid]["items"] if i["kind"] == "docker"} - {base}   # o nome de um vizinho leva ao vizinho
        words = [w for w in dict.fromkeys([base, *(x.lower() for x in project), re.split(r"[-_.]", base)[0]]) if re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", w) and w not in others]
        ips = list(dict.fromkeys(x for x in (addr, *(x["ip"] for x in web if x["scope"] == "lan")) if x and re.fullmatch(r"[\d.]+", x)))
        label = re.sub(r"[^a-z0-9-]", "-", (g.get("name") or "").lower())
        host = [w for w in dict.fromkeys([label, label.split("-")[0]]) if w and w not in others] if kind == "service" else []
        own, known, named = web_names(vmid, words, ips, host)
        try:
            sites = proxy_sites(run(vmid, "sh", "-c", READ_PROXY, timeout=15).stdout)
        except (OSError, subprocess.TimeoutExpired):
            sites = []
        real = ask_dns(vmid, sorted({n for s in sites for n in s["names"]})[:200])   # um nome que o DNS não conhece não abre
        sites = [{**s, "names": [n for n in s["names"] if real.get(n)]} for s in sites]
        mine = {x["host"] for x in rows}
        ports = sorted({int(n) for h, n in re.findall(r"^L\|(\S+):(\d+)$", r.stdout, re.M) if not h.startswith(("127.", "[::1]"))} - mine - {22})[:80]
        for x in web:
            here = [h for h in (*known, None if known else own, x["ip"] or addr) if h] if x["scope"] == "lan" else []
            sure = proxied(sites, x, addr) if x["host"] else []
            if x["scope"] == "lan" and any(re.match(r"https://[^/:]+:%d(/|$)" % x["host"], u) for u in sure):
                x["kind"] = "https"   # o proxy só abre o TLS para os nomes que conhece
            x["urls"] = list(dict.fromkeys([*sure, *named, *(f"{x['kind']}://{'[%s]' % h if ':' in h else h}:{x['host']}" for h in here)]))
            if known and not x["urls"] and addr:
                found = proxy_port(vmid, x, known[0], addr, ports)
                x["urls"] = [found] if found else []
            x["guess"] = f"https://{known[0]}:{443 if x['port'] == 80 else x['port']}" if known and not x["urls"] else None   # o nome existe, mas o endereço não foi confirmado
    return {"on": on, "addr": addr, "ports": rows}


# Perfis de pausa: quantos segundos esperar entre um container e o próximo, ao desligar e ao ligar. Um perfil é de uma máquina
# ou global (vmid 0). Vale o da máquina; sem nenhum dela, o global; sem global, ou com os perfis desligados, tudo vai direto.
# Tudo o que é automático (stacks, projetos, ligar a máquina) usa o padrão; ao desligar uma máquina, a página pergunta qual usar.
PACE_FILE = SETTINGS / "ritmos.json"   # {"on", "off": [vmid], "profiles": [{"id","vmid","name","up","down"}], "default": {vmid: id}}
# Scripts do host (backups) perguntam aqui: /pausa ("101 15 15" = ligar, desligar; "*" = as outras) e /neon-pace. Só o root abre.
# curl -sf -m 5 --unix-socket /run/painel-pve.sock http://painel/pausa
PACE_SOCK = E.get("PACE_SOCK", "/run/painel-pve.sock")
MAX_PACES, MAX_GAP = 200, 600


def clean_pace(d, code="pace"):
    ok = lambda v: type(v) is int and 0 <= v < 2 * 10**9
    if not (isinstance(d, dict) and type(d.get("on")) is bool and isinstance(d.get("off"), list) and len(d["off"]) <= 1000 and all(map(ok, d["off"]))
            and isinstance(d.get("profiles"), list) and len(d["profiles"]) <= MAX_PACES and isinstance(d.get("default"), dict)):
        raise Refuse(code)
    out, use = [], {}
    for x in d["profiles"]:
        if not (isinstance(x, dict) and ok(x.get("vmid")) and isinstance(x.get("name"), str) and 0 < len(x["name"].strip()) <= 40
                and all(type(x.get(k)) is int and 0 <= x[k] <= MAX_GAP for k in ("up", "down"))
                and (x.get("id") is None or isinstance(x["id"], str) and re.fullmatch(r"p-[0-9a-f]{8}", x["id"]))):
            raise Refuse(code)
        out.append({"id": x.get("id") or "p-" + secrets.token_hex(4), "vmid": x["vmid"], "name": x["name"].strip(), "up": x["up"], "down": x["down"]})
    if len({x["id"] for x in out}) < len(out):
        raise Refuse(code)
    for x in out:   # quem tem perfil tem um padrão: o escolhido ou, sem escolha, o primeiro (que pode ser o único)
        v = str(x["vmid"])
        if d["default"].get(v) == x["id"] or v not in use:
            use[v] = x["id"]
    return {"on": d["on"], "off": sorted(set(d["off"])), "profiles": out, "default": use}


NO_PACE = {"on": True, "off": [], "profiles": [], "default": {}}
try:
    pace = clean_pace(json.loads(PACE_FILE.read_text()))
except FileNotFoundError:
    pace = NO_PACE


def paces(vmid):
    """Os perfis que valem numa máquina: os dela ou, sem nenhum, os globais."""
    if not pace["on"] or vmid in pace["off"]:
        return []
    return [x for x in pace["profiles"] if x["vmid"] == vmid] or [x for x in pace["profiles"] if x["vmid"] == 0]


def usual(vmid):
    """O perfil padrão de uma máquina, ou None."""
    return next((x for x in paces(vmid) if pace["default"].get(str(x["vmid"])) == x["id"]), None)


def gap_of(vmid, way):
    return (usual(vmid) or {way: 0})[way]


def save_pace(d):
    global pace
    new = clean_pace(d)
    with lock:
        write_private(PACE_FILE, new)
        pace = new
    synced.clear()

    def tell():   # as máquinas ligadas recebem a pausa nova já; as outras, quando forem lidas
        for g in list(state["guests"]):
            if g["type"] == "lxc" and g["status"] == "running":
                inspect(g["id"])
            elif g["id"] in boxes:
                agent_next.pop(g["id"], None)
                agent_inside(g["id"])
    threading.Thread(target=tell, daemon=True).start()
    return {"ok": True, **new}


def gaps():
    # -1 não é máquina nenhuma: cai no global
    own = sorted({x["vmid"] for x in pace["profiles"]} | set(pace["off"]) - {0})
    return "".join(f"{v or '*'} {gap_of(v or -1, 'up')} {gap_of(v or -1, 'down')}\n" for v in [0, *(v for v in own if v)])


class PaceHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        text = {"/pausa": gaps, "/neon-pace": lambda: GUEST_PACE}.get(self.path)
        data = text().encode() if text else b""
        self.send_response(200 if text else 404)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class PaceServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def serve_pace():
    try:
        os.unlink(PACE_SOCK)
    except FileNotFoundError:
        pass
    old = os.umask(0o177)
    try:
        server = PaceServer(PACE_SOCK, PaceHandler)
    finally:
        os.umask(old)
    threading.Thread(target=server.serve_forever, daemon=True).start()


# Dentro do CT ou da VM. O Docker sobe tudo de uma vez; um container parado com `docker stop` ele deixa parado. Então, quando a máquina
# desliga, a lista do que rodava é anotada e tudo é parado; quando ela liga, a lista sobe um por vez, primeiro quem os outros
# precisam (depends_on do Compose). Se a máquina cair sem desligar, não há lista e o Docker sobe tudo junto, como sempre.
# Com `restart: always` o Docker ligaria até os parados; por isso, enquanto a máquina está desligada, eles ficam em `unless-stopped`.
GUEST_PACE = r"""#!/bin/sh
# Starts the containers of this machine one at a time after a boot. Installed by Proxmox Neon Dashboard.
# To stop them one at a time before a shutdown: neon-pace stop. To give up and start them again: neon-pace resume
D=/var/lib/neon-pace
order() {
  [ $# -gt 0 ] || return 0
  docker inspect -f '{{.Id}}|{{.Name}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{index .Config.Labels "com.docker.compose.depends_on"}}' "$@" 2>/dev/null | awk -F'|' '
    function depth(i, lvl,   a, n, k, m, d, j) { if (lvl > 20) return 0; n = split(deps[i], a, ","); m = 0
      for (k = 1; k <= n; k++) { sub(/:.*/, "", a[k]); j = at[proj[i] "|" a[k]]; if (a[k] != "" && j) { d = 1 + depth(j, lvl + 1); if (d > m) m = d } } return m }
    { id[NR] = $1; name[NR] = $2; proj[NR] = $3; deps[NR] = $5; if ($3 != "") at[$3 "|" $4] = NR }
    END { for (i = 1; i <= NR; i++) print depth(i, 0) "|" name[i] "|" id[i] }' | sort -t'|' -k1,1n -k2,2 | cut -d'|' -f3
}
# With "restart: always" Docker starts even the stopped ones at boot: until they're back they stay as "unless-stopped"
hold() {
  l=$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}} {{.Id}}' $(cat $D/list) 2>/dev/null | awk '$1 == "always" { print $2 }')
  [ -z "$l" ] || { echo "$l" >> $D/always; docker update --restart=unless-stopped $l >/dev/null 2>&1; }
}
back() {
  [ -s $D/always ] || return 0
  docker update --restart=always $(sort -u $D/always) >/dev/null 2>&1
  rm -f /var/lib/neon-pace/always
}
case "$1" in
  order) shift; order "$@" ;;
  keep) mkdir -p $D; touch $D/off; cat > $D/list.new; mv $D/list.new $D/list; hold ;;
  forget) rm -f /var/lib/neon-pace/list; back ;;
  boot)
    rm -f /var/lib/neon-pace/off /var/lib/neon-pace/stopping
    [ -s $D/list ] || [ -s $D/always ] || exit 0
    i=0; until docker info >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 90 ] || { echo "Docker did not answer"; exit 1; }; sleep 2; done
    up=$(cat $D/up 2>/dev/null); first=1; bad=
    for c in $(order $(cat $D/list 2>/dev/null)); do
      [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = true ] && continue
      [ -n "$first" ] || sleep "${up:-0}"
      [ ! -e $D/off ] || exit 0
      first=; docker start "$c" >/dev/null && echo "started $(docker inspect -f '{{.Name}}' "$c")" || bad="$bad $c"
    done
    for c in $bad; do sleep "${up:-0}"; [ ! -e $D/off ] || exit 0; docker start "$c" >/dev/null || echo "did not start: $c"; done
    back; rm -f /var/lib/neon-pace/list ;;
  stop)
    down=$(cat $D/down 2>/dev/null); first=1; touch $D/off $D/stopping
    { docker ps -q --no-trunc; cat $D/list 2>/dev/null; } | sort -u > $D/list.new; mv $D/list.new $D/list; hold
    for c in $(order $(cat $D/list) | awk '{ l[NR] = $0 } END { for (i = NR; i; i--) print l[i] }'); do
      [ -n "$first" ] || sleep "${down:-0}"
      [ -e $D/stopping ] || exit 0
      first=; docker stop "$c" >/dev/null && echo "stopped $(docker inspect -f '{{.Name}}' "$c")"
    done ;;
  resume) rm -f /var/lib/neon-pace/stopping; systemctl restart --no-block neon-pace.service ;;
  bye)
    case "$(systemctl is-system-running)" in stopping) ;; *) exit 0 ;; esac
    touch $D/off
    { docker ps -q --no-trunc; cat $D/list 2>/dev/null; } | sort -u > $D/list.new; mv $D/list.new $D/list; hold
    l=$(docker ps -q); [ -z "$l" ] || docker stop $l >/dev/null ;;
esac
exit 0
"""
GUEST_UNIT = """[Unit]
Description=Start the containers one at a time (Proxmox Neon Dashboard)
After=docker.service

[Service]
Type=exec
RemainAfterExit=yes
ExecStart=/bin/sh /usr/local/sbin/neon-pace boot
ExecStop=/bin/sh /usr/local/sbin/neon-pace bye
TimeoutStopSec=100

[Install]
WantedBy=multi-user.target
"""
# $1 = segundos ao ligar, ou "-" para tirar; $2 = programa; $3 = unidade; $4 = segundos ao desligar. Com uma lista à espera, não tira: ela ainda vai religar os containers.
PACE_SETUP = """command -v docker >/dev/null 2>&1 && [ -d /run/systemd/system ] || { echo NO; exit 0; }
p=/usr/local/sbin/neon-pace u=/etc/systemd/system/neon-pace.service
if [ "$1" = - ]; then
  [ -e $u ] || exit 0; [ ! -s /var/lib/neon-pace/list ] && [ ! -s /var/lib/neon-pace/always ] || exit 0
  systemctl disable -q --now neon-pace.service; rm -f /usr/local/sbin/neon-pace /etc/systemd/system/neon-pace.service /var/lib/neon-pace/up /var/lib/neon-pace/down /var/lib/neon-pace/off /var/lib/neon-pace/stopping; systemctl daemon-reload; exit
fi
set -e; mkdir -p /var/lib/neon-pace; echo "$1" > /var/lib/neon-pace/up; echo "$4" > /var/lib/neon-pace/down
printf %s "$2" > $p.new; chmod 755 $p.new; mv $p.new $p
[ "$(cat $u 2>/dev/null; echo .)" = "$3." ] || { printf %s "$3" > $u; systemctl daemon-reload; }
systemctl enable -q --now neon-pace.service"""
synced = {}      # vmid -> a pausa que já está na máquina


def sync_pace(vmid, x):
    """Deixa na máquina quem liga os containers um por vez, ou tira."""
    up, down = (str(x["up"]), str(x["down"])) if x else ("-", "")
    r = run(vmid, "sh", "-c", PACE_SETUP, "sh", up, GUEST_PACE, GUEST_UNIT, down, timeout=30)
    if r.returncode or "NO" in r.stdout.split():
        raise Refuse("pacein", detail=(r.stderr.strip() or "Docker, systemd")[:200])


def keep_synced(vmid):
    x = usual(vmid)
    want = (x["up"], x["down"]) if x else "-"
    if vmid in slow or synced.get(vmid) == want or not (boxes.get(vmid) or any(i["kind"] == "docker" for i in inner.get(vmid, {}).get("items", []))):
        return
    synced[vmid] = want   # uma falha não se repete a cada leitura
    try:
        sync_pace(vmid, x)
    except Exception as e:
        print(f"pausa vmid={vmid}: {e!r} {getattr(e, 'out', '')}", file=sys.stderr, flush=True)


def ranked(items):
    """Containers na ordem de ligar: primeiro quem os outros precisam."""
    by = {(i.get("group"), i.get("svc")): i for i in items if i.get("group")}

    def depth(i, lvl=0):
        return 0 if lvl > 20 else max((1 + depth(d, lvl + 1) for d in (by.get((i.get("group"), n)) for n in i.get("deps", [])) if d), default=0)
    return sorted(items, key=lambda i: (depth(i), i["name"]))


slow = {}        # vmid -> desligamento devagar em andamento: {"action","done","total","back","cancel"}
SLOW_FILE = DATA / "desligando.json"   # se o painel reiniciar no meio, ele continua


def slow_stop(vmid, action, pid):
    """Fecha um container por vez, com a pausa do perfil, e só então desliga (ou reinicia) a máquina."""
    with lock:
        g = next((g for g in state["guests"] if g["id"] == vmid), None)
        x = next((x for x in paces(vmid) if x["id"] == pid), None)
        if not g or g["type"] not in ("lxc", "qemu") or action not in ("shutdown", "reboot"):
            raise Refuse("action")
        if not x:
            raise Refuse("pace")
        if vmid in slow:
            raise Refuse("working")
        if g["status"] != "running" or g.get("paused"):
            raise Refuse("stopped")
        if g.get("lock"):
            raise Refuse("locked", lock=g["lock"])
        job = slow[vmid] = {"action": action, "done": 0, "total": 0, "back": False, "cancel": threading.Event()}
    try:
        if g["type"] == "qemu":
            on = vm_boxes(vmid)
        else:
            inspect(vmid)
            info = inner.get(vmid, {})
            if info.get("error"):
                raise Refuse(info["error"]["error"], **{k: v for k, v in info["error"].items() if k != "error"})
            on = [i for i in info["items"] if i["kind"] == "docker" and i["on"]]
        todo = ranked(on)[::-1]
        job["total"] = len(todo)
        if todo:
            # sem isto os containers parados aqui não voltariam quando a máquina ligar
            sync_pace(vmid, usual(vmid) or x)
            synced.pop(vmid, None)
            r = run(vmid, "sh", "-c", '{ docker ps -q --no-trunc; cat /var/lib/neon-pace/list 2>/dev/null; } | sort -u | sh /usr/local/sbin/neon-pace keep', timeout=60)
            if r.returncode:
                raise Refuse("pacein", detail=r.stderr.strip()[:200])
        note_slow(vmid, {"action": action, "profile": pid, "time": time.time()})
    except BaseException:
        slow.pop(vmid, None)
        raise

    def work():
        off, end = [], "ok"
        try:
            for i in todo:
                if off and job["cancel"].wait(x["down"]) or job["cancel"].is_set():
                    break
                r = run(vmid, "docker", "stop", i["name"], timeout=300)
                if r.returncode and not GONE_RE.search(r.stderr):
                    raise RuntimeError(r.stderr.strip()[:200])
                off.append(i)
                job["done"] += 1
            if not job["cancel"].is_set():
                guest_action(vmid, action)
                return
            end = "cancelado"
        except Exception as e:
            end = getattr(e, "out", None) or repr(e)
            job["error"] = getattr(e, "out", None) or {"error": "item", "detail": str(e)[:200]}
        finally:
            if end != "ok":   # cancelado ou não deu: volta o que já tinha parado
                job.update(back=True, done=0, total=len(off))
                for n, i in enumerate(off[::-1]):
                    time.sleep(x["up"] if n else 0)
                    try:
                        run(vmid, "docker", "start", i["name"], timeout=150)
                    except Exception as e:
                        print(f"religar vmid={vmid} {i['name']}: {e!r}", file=sys.stderr, flush=True)
                    job["done"] += 1
                try:
                    run(vmid, "sh", "/usr/local/sbin/neon-pace", "resume")   # o que ainda faltar da lista, a própria máquina liga
                except Exception as e:
                    print(f"religar vmid={vmid}: {e!r}", file=sys.stderr, flush=True)
            note_slow(vmid, None)
            slow.pop(vmid, None)
            if job.get("error"):
                slow_errors[vmid] = {**job["error"], "time": time.time()}
            print(f"desligar devagar vmid={vmid} acao={action!r} perfil={x['name']!r} parados={len(off)} resultado={end}", flush=True)
            wake.set()
            poke.set()
    slow_errors.pop(vmid, None)
    threading.Thread(target=work, daemon=True).start()


def slow_info(vmid):
    j, e = slow.get(vmid), slow_errors.get(vmid)
    return {k: j[k] for k in ("action", "done", "total", "back")} if j else {"error": e} if e and time.time() - e["time"] < 60 else None


slow_errors = {}     # vmid -> por que o último desligamento devagar não terminou


def note_slow(vmid, d):
    with work_lock:
        try:
            old = json.loads(SLOW_FILE.read_text())
        except (OSError, ValueError):
            old = {}
        old.pop(str(vmid), None)
        write_private(SLOW_FILE, {**old, **({str(vmid): d} if d else {})})


def resume_slow():
    """O painel reiniciou com uma máquina fechando os containers: continua. Depois de 1 h, só esquece."""
    try:
        old = json.loads(SLOW_FILE.read_text())
    except (OSError, ValueError):
        return
    for _ in range(60):
        if state["updated"]:
            break
        time.sleep(1)
    for v, d in old.items():
        try:
            if time.time() - d["time"] > 3600:
                raise Refuse("timeout")
            slow_stop(int(v), d["action"], d["profile"])
        except Exception as e:
            note_slow(v, None)
            print(f"desligar devagar vmid={v}: não continuou: {e!r} {getattr(e, 'out', '')}", file=sys.stderr, flush=True)


def stack_start(sid_, action, auto=False):
    """Liga na ordem da lista e desliga na ordem inversa, em segundo plano. Um erro não interrompe os outros."""
    with lock:
        s = next((x for x in stacks if x["id"] == sid_), None)
        if not s:
            raise Refuse("nostack")
        todo = [i for i in s["items"] if not is_gone(i["vmid"], i["kind"], i["name"])]
        if not todo:
            raise Refuse("stackempty")
        if sid_ in jobs and jobs[sid_]["running"]:
            raise Refuse("stackbusy")
        job = jobs[sid_] = {"action": action, "done": 0, "total": len(todo), "running": True, "errors": [], "auto": auto, "day": time.localtime().tm_wday, "at": time.strftime("%H:%M")}
        if action == "stop":
            todo.reverse()

    def work():
        way = "up" if action == "start" else "down"
        try:
            for n, i in enumerate(todo):
                try:
                    if auto and action == "stop" and any(g["id"] == i["vmid"] and g["status"] != "running" for g in state["guests"]):
                        job["done"] += 1   # a máquina inteira está desligada: não há o que parar
                        continue
                    if i["vmid"] not in inner:
                        raise Refuse("notrunning")
                    if n and gap_of(i["vmid"], way) and item_status(i, {g["id"]: g for g in state["guests"] + server_cards()})["on"] != (action == "start"):
                        time.sleep(gap_of(i["vmid"], way))   # quem já está como pedido não faz ninguém esperar
                    cmd = ["docker", action, i["name"]] if i["kind"] == "docker" else service_cmd(i["vmid"], action, i["name"])
                    r = run(i["vmid"], *cmd, timeout=150)
                    if r.returncode and not GONE_RE.search(r.stderr):   # apagado agora há pouco: segue para o próximo
                        raise Refuse("item", detail=(r.stderr.strip() or str(r.returncode))[:200])
                    if i["kind"] == "service":
                        remember_stopped(i["vmid"], **({"add": [i["name"]]} if action == "stop" else {"drop": [i["name"]]}))
                except subprocess.TimeoutExpired:
                    job["errors"].append({"name": i["name"], "error": "timeout"})
                except Refuse as e:
                    job["errors"].append({"name": i["name"], **e.out})
                except Exception as e:
                    job["errors"].append({"name": i["name"], "error": "item", "detail": str(e)[:200]})
                job["done"] += 1
            for v in {i["vmid"] for i in todo} & set(inner):
                inspect(v)
        finally:
            job["running"] = False
            print(f"stack fim id={sid_} acao={action!r} itens={job['done']} erros={len(job['errors'])}", flush=True)
    threading.Thread(target=work, daemon=True).start()


# Máquinas remotas (fora deste Proxmox), por SSH. O número deles começa em EXT, acima de qualquer VM ou CT.
EXT = 10**9
MAX_SERVERS = 50
SERVERS_FILE = SETTINGS / "servidores.json"
SSH = DATA / "ssh"            # chave do painel: fora da pasta de ajustes, para não ir em backup nem no arquivo baixado
try:
    servers = {s["id"]: s for s in json.loads(SERVERS_FILE.read_text())}
except FileNotFoundError:
    servers = {}
server_info = {}              # id -> {"status","cpu","mem",...,"error"}
cpu_last = {}                 # id -> (total, ocioso) da leitura anterior
HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252}[A-Za-z0-9])?|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]+")
KEY_RE = re.compile(r"(?:ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/]{40,2000}={0,2}")
# Serviços de uma máquina remota, sempre no formato do `systemctl list-units`. No macOS são os do usuário (launchd):
# os do sistema pedem senha de administrador, que o painel não tem.
REMOTE_UNITS = r"""
if command -v systemctl >/dev/null 2>&1; then systemctl list-units --type=service --all --no-legend --plain 2>/dev/null || echo NOSYSTEMD
elif command -v launchctl >/dev/null 2>&1; then
  { launchctl print "gui/$(id -u)" 2>/dev/null | awk '/^\tservices = \{/{f=1;next} f&&/^\t\}/{exit} f&&NF==3{print "L", $1, $2, $3}'
    for f in "$HOME"/Library/LaunchAgents/*.plist /Library/LaunchAgents/*.plist; do [ -f "$f" ] && { f=${f##*/}; echo "F ${f%.plist}"; }; done
  } | awk '$1=="L"{pid[$4]=$2; code[$4]=$3; next}
    NF==2 && !seen[$2]++ {n=$2; if(!(n in pid)) s="inactive dead"; else if(pid[n]>0) s="active running"; else if(code[n]+0>0) s="failed failed"; else s="active waiting"
      print n ".service loaded " s ""}'
else echo NOSYSTEMD; fi
"""
SERVER_PROBE = r"""
if command -v docker >/dev/null 2>&1; then
  docker ps -a --format 'D|{{.Names}}|{{.State}}|{{.Status}}|{{.Label "com.docker.compose.project"}}|{{.Image}}|{{.Label "com.docker.compose.service"}}|{{.Label "com.docker.compose.depends_on"}}' || echo DOCKERDOWN
fi
if [ -r /proc/stat ]; then
  echo "X|cpus|$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN)"
  echo "X|os|$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Linux}")"
  sed -n '1s/^/X|stat|/p' /proc/stat
  awk '/^MemTotal|^MemAvailable/{print "X|" $1 "|" $2}' /proc/meminfo
  sed 's/^/X|up|/' /proc/uptime
elif command -v sw_vers >/dev/null 2>&1; then
  n=$(sysctl -n hw.ncpu); m=$(sysctl -n hw.memsize)
  echo "X|cpus|$n"; echo "X|os|macOS $(sw_vers -productVersion)"
  ps -A -o %cpu= | awk -v n="$n" '{s+=$1} END{print "X|cpu|" s/100/n}'
  vm_stat | awk -v m="$m" '/page size of/{for(i=1;i<NF;i++) if($i=="of") p=$(i+1)} /^Anonymous pages|^Pages wired down|^Pages occupied by compressor/{u+=$NF} /^Pages purgeable/{u-=$NF}
    END{printf "X|memory|%.0f|%.0f\n", u*p, m}'
  echo "X|up|$(( $(date +%s) - $(sysctl -n kern.boottime | sed 's/^{ sec = \([0-9]*\).*/\1/') ))"
fi
{ df -Pk /System/Volumes/Data 2>/dev/null || df -Pk /; } | sed -n '$s/^/X|df|/p'
# discos montados além do principal; os de rede ficam de fora (um servidor fora do ar travaria a leitura)
if [ -d /System/Volumes/Data ]; then
  ro=$(mount | sed -n 's/^\(\/dev\/[^ ]*\) on .*read-only.*/\1/p')
  df -Pkl | awk -v ro="$ro" 'BEGIN{n=split(ro,a,"\n"); for(i=1;i<=n;i++) r[a[i]]=1} /^\/dev\// && / \/Volumes\// && !($1 in r)' | sed 's/^/X|vol|/'
else
  { df -Pkl 2>/dev/null || df -Pk; } | awk '/^\/dev\// && !/^\/dev\/(loop|fuse)/ && $6!="/" && $6 !~ /^\/(boot|efi)/ && !s[$1]++ {print "X|vol|" $0} $6=="/"{s[$1]=1}'
  command -v zfs >/dev/null 2>&1 && zfs list -Hp -d0 -t filesystem -o name,used,avail 2>/dev/null | awk -F'\t' '{printf "X|vol|zfs %.0f %.0f %.0f x %s\n", ($2+$3)/1024, $2/1024, $3/1024, $1}'
fi
if [ $# -gt 0 ]; then
  if command -v systemctl >/dev/null 2>&1; then systemctl show -p LoadState --value -- "$@" 2>/dev/null | sed -n '/./s/^/L|/p'
  elif launchctl print "gui/$(id -u)" >/dev/null 2>&1; then for n in "$@"; do echo 'L|list'; done; fi   # no Mac, a lista abaixo é completa
fi
echo SYSTEMD
""" + REMOTE_UNITS + "echo FIM\n"
# $1 = start, stop ou restart; $2 = nome do serviço
REMOTE_ACTION = r"""
if command -v systemctl >/dev/null 2>&1; then
  if [ "$(id -u)" = 0 ]; then exec systemctl "$1" -- "$2.service"; fi
  exec sudo -n systemctl "$1" -- "$2.service"
fi
d="gui/$(id -u)"; j="$d/$2"
loaded() { launchctl print "$j" >/dev/null 2>&1; }
if [ "$1" = stop ]; then
  loaded || exit 0
  out=$(launchctl bootout "$j" 2>&1); i=0
  while loaded; do i=$((i+1)); [ $i -gt 60 ] && { echo "${out:-timeout}" >&2; exit 1; }; sleep 1; done
  exit 0
fi
if ! loaded; then
  f="$HOME/Library/LaunchAgents/$2.plist"; [ -f "$f" ] || f="/Library/LaunchAgents/$2.plist"
  launchctl bootstrap "$d" "$f" || exit 1
  launchctl print "$j" | grep -q 'state = running' && exit 0
  exec launchctl kickstart "$j"
fi
if [ "$1" = restart ]; then exec launchctl kickstart -k "$j"; fi
exec launchctl kickstart "$j"
"""


def service_cmd(vmid, action, name):
    return ["sh", "-c", REMOTE_ACTION, "sh", action, name] if vmid >= EXT else ["systemctl", action, "--", name + ".service"]


def public_key():
    """Chave pública do painel; criada na primeira vez que alguém abre a janela de servidores."""
    key = SSH / "id_ed25519"
    with lock:
        if not key.exists():
            SSH.mkdir(mode=0o700, parents=True, exist_ok=True)
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "proxmox-dashboard", "-f", str(key)], check=True, timeout=20)
    return " ".join((SSH / "id_ed25519.pub").read_text().split()[:2]) + " proxmox-dashboard"


def ssh_via(s):
    """Quando o host não alcança o servidor, a conexão sai por dentro de um CT que alcança (uma VPN, por exemplo)."""
    if not s.get("via"):
        return {}
    # as duas direções terminam juntas: um `nc` esquecido no CT seguraria a conexão e a saída do ssh
    pipe = 'exec 3<>"/dev/tcp/$0/$1" 4<&0 || exit 1; cat <&3 & cat <&4 >&3 & wait -n; kill $(jobs -p) 2>/dev/null'
    return {"ProxyCommand": f"lxc-attach -n {s['via']} --clear-env --set-var PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                            f" -- bash -c {shlex.quote(pipe)} %h %p 2>/dev/null"}


def ssh_args(s):
    known, line = SSH / f"known-{s['id']}", f"s{s['id']} {s['key']}\n"
    if not known.exists() or known.read_text() != line:
        SSH.mkdir(mode=0o700, parents=True, exist_ok=True)
        known.write_text(line)
    o = {"BatchMode": "yes", "IdentitiesOnly": "yes", "StrictHostKeyChecking": "yes", "UserKnownHostsFile": known,
         "GlobalKnownHostsFile": "/dev/null", "HostKeyAlias": f"s{s['id']}", "ConnectTimeout": 8, "ServerAliveInterval": 10,
         "ServerAliveCountMax": 2, "ControlMaster": "auto", "ControlPath": SSH / f"c{s.get('via') or 0}-%C", "ControlPersist": 90, **ssh_via(s)}
    return ["ssh", "-F", "/dev/null", "-T", "-i", str(SSH / "id_ed25519"), "-p", str(s["port"]), "-l", s["user"],
            *(x for k, v in o.items() for x in ("-o", f"{k}={v}"))]


def ssh_run(s, *cmd, timeout=20):
    # o PATH de sessões sem terminal costuma não ter o Docker do Homebrew, do Snap ou do /usr/local
    line = 'PATH="$PATH:/usr/local/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/snap/bin"; export PATH; LC_ALL=C exec ' + shlex.join(cmd)
    r = subprocess.run([*ssh_args(s), "--", s["host"], "exec sh -c " + shlex.quote(line)], stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, errors="replace", timeout=timeout)
    if r.returncode == 255:
        err = r.stderr.strip()
        if "Host key verification failed" in err or "IDENTIFICATION HAS CHANGED" in err:
            raise Refuse("sshkey")
        if "Permission denied" in err:
            raise Refuse("sshauth", user=s["user"])
        raise Refuse("sshhost", detail=(err.splitlines() or ["?"])[-1][:160])
    return r


def run(vmid, *cmd, timeout=20):
    """Roda um comando num CT (lxc-attach), numa VM (agente) ou num servidor de fora (SSH)."""
    if vmid < EXT:
        return (vm_exec if is_vm(vmid) else pct)(vmid, *cmd, timeout=timeout)
    s = servers.get(vmid)
    if not s:
        raise Refuse("noserver")
    return ssh_run(s, *cmd, timeout=timeout)


def read_stats(vmid, lines):
    x = {}
    for l in lines:
        if l.startswith("X|"):
            _, k, v = l.split("|", 2)
            x[k.rstrip(":")] = v
    out = {"cpu": None, "cpus": 0, "mem": None, "maxmem": 0, "disk": None, "maxdisk": 0, "uptime": 0, "os": "", "volumes": []}
    out.update(cpus=int(x.get("cpus") or 0), os=x.get("os", ""))
    if "cpu" in x:
        out["cpu"] = min(1, float(x["cpu"]))
    if "memory" in x:
        out["mem"], out["maxmem"] = (int(v) for v in x["memory"].split("|"))
    if "stat" in x:
        f = [int(v) for v in x["stat"].split()[1:9]]
        now, last = (sum(f), f[3] + f[4]), cpu_last.get(vmid)
        cpu_last[vmid] = now
        if last and now[0] > last[0]:
            out["cpu"] = max(0, 1 - (now[1] - last[1]) / (now[0] - last[0]))
        else:
            out["cpu"] = 0
    if "MemTotal" in x and "MemAvailable" in x:
        out.update(maxmem=int(x["MemTotal"]) * 1024, mem=(int(x["MemTotal"]) - int(x["MemAvailable"])) * 1024)
    if "up" in x:
        out["uptime"] = float(x["up"].split()[0])
    f = x.get("df", "").split()
    if len(f) >= 6:
        out.update(maxdisk=int(f[-5]) * 1024, disk=int(f[-4]) * 1024)
    for l in lines:
        v = l[6:].split(None, 5) if l.startswith("X|vol|") else []
        if len(v) == 6 and all(n.isdigit() for n in v[1:4]) and int(v[1]):
            out["volumes"].append({"name": v[5].removeprefix("/Volumes/"), "total": int(v[1]) * 1024, "free": int(v[3]) * 1024})
    out["volumes"] = sorted(out["volumes"], key=lambda d: d["name"].lower())[:40]
    return out


def probe_server(s):
    ask = asked_units(s["id"])
    r = ssh_run(s, "sh", "-c", SERVER_PROBE, "sh", *ask, timeout=25)
    lines = r.stdout.splitlines()
    return read_stats(s["id"], lines), parse_probe(s["id"], r, ask)


def inspect_server(vmid):
    s = servers.get(vmid)
    if not s:
        return
    try:
        info, content = probe_server(s)
        info["status"] = "running"
    except Exception as e:
        info = {"status": "offline", "error": e.out if isinstance(e, Refuse) else {"error": "sshhost", "detail": "timeout"}
                if isinstance(e, subprocess.TimeoutExpired) else {"error": "inner", "detail": str(e)[:160]}}
        content = None
    if servers.get(vmid) is not s:   # editado ou apagado enquanto lia
        return
    server_info[vmid] = info
    if content:
        inner[vmid] = content
    else:
        inner.pop(vmid, None)
        cpu_last.pop(vmid, None)


def server_cards():
    blank = {"status": "reading", "cpu": None, "cpus": 0, "mem": None, "maxmem": 0, "disk": None, "maxdisk": 0, "uptime": 0, "volumes": [], "error": None}
    return [{**blank, **server_info.get(i, {}), "id": i, "type": "docker", "name": s["name"], "ip": s["host"],
             "port": s["port"], "user": s["user"], "via": s.get("via"), "lock": None, "memHost": False} for i, s in list(servers.items())]


def poll_servers():
    with ThreadPoolExecutor(8) as ex:
        while True:
            list(ex.map(inspect_server, list(servers)))
            time.sleep(READ_EVERY)
            while not watching():
                time.sleep(1)


def clean_server(d, code="server"):
    name, host, port, user = (d.get(k) for k in ("name", "host", "port", "user"))
    if not (isinstance(name, str) and 0 < len(name.strip()) <= 60 and isinstance(host, str) and HOST_RE.fullmatch(host.strip())
            and type(port) is int and 0 < port < 65536 and isinstance(user, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9._-]{0,63}", user.strip())):
        raise Refuse(code)
    via = d.get("via")
    if via is not None and not (type(via) is int and 0 < via < EXT):
        raise Refuse(code)
    return {"name": name.strip(), "host": host.strip(), "port": port, "user": user.strip(), "via": via}


def scan_key(s):
    """Pergunta ao servidor qual é a chave dele, sem tentar entrar."""
    tmp = SSH / ("novo-" + secrets.token_hex(6))
    SSH.mkdir(mode=0o700, parents=True, exist_ok=True)
    o = {"StrictHostKeyChecking": "accept-new", "UserKnownHostsFile": tmp, "GlobalKnownHostsFile": "/dev/null", "HashKnownHosts": "no",
         "HostKeyAlias": "novo", "PreferredAuthentications": "none", "BatchMode": "yes", "ConnectTimeout": 8, **ssh_via(s)}
    try:
        r = subprocess.run(["ssh", "-F", "/dev/null", "-T", "-p", str(s["port"]), "-l", s["user"], *(x for k, v in o.items() for x in ("-o", f"{k}={v}")),
                            "--", s["host"], "true"], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=20)
        for l in tmp.read_text().splitlines() if tmp.exists() else []:
            p = l.split()
            if len(p) >= 3 and KEY_RE.fullmatch(f"{p[1]} {p[2]}"):
                return f"{p[1]} {p[2]}"
    except subprocess.TimeoutExpired:
        raise Refuse("sshhost", detail="timeout")
    finally:
        tmp.unlink(missing_ok=True)
    raise Refuse("sshhost", detail=(r.stderr.strip().splitlines() or [f"{s['host']}:{s['port']}"])[-1][:160])


def fingerprint(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(key.split()[1])).digest()).decode().rstrip("=")


def close_ssh(s):
    subprocess.run([*ssh_args(s), "-O", "exit", "--", s["host"]], stdin=subprocess.DEVNULL, capture_output=True, timeout=10)


def server_action(path, d):
    """Cria, altera ou tira um servidor do painel. Nada muda no servidor em si."""
    global servers, chosen
    i = d.get("id")
    old = servers.get(i) if type(i) is int else None
    if i is not None and not old:
        raise Refuse("noserver")
    if path.endswith("/apagar"):
        if not old:
            raise Refuse("noserver")
        with lock:
            new = {k: v for k, v in servers.items() if k != i}
            write_private(SERVERS_FILE, list(new.values()))
            servers = new
            if str(i) in chosen:
                left = {k: v for k, v in chosen.items() if k != str(i)}
                write_private(SERVICES_FILE, left)
                chosen = left
        for x in (inner, server_info, units_now, cpu_last):
            x.pop(i, None)
        close_ssh(old)
        (SSH / f"known-{i}").unlink(missing_ok=True)
        return {"ok": True}
    if not old and len(servers) >= MAX_SERVERS:
        raise Refuse("serverlimit", max=MAX_SERVERS)
    s = {"id": i or EXT + secrets.randbelow(EXT), **clean_server(d)}
    if old and all(old.get(k) == s[k] for k in ("host", "port", "user", "via")) and server_info.get(i, {}).get("status") == "running":
        s["key"] = old["key"]        # só mudou o nome
    else:
        public_key()
        s["key"] = scan_key(s)
        fp = fingerprint(s["key"])
        if not old or old["key"] != s["key"]:
            if d.get("fingerprint") is None:
                return {"confirm": fp}
            if d["fingerprint"] != fp:
                raise Refuse("sshkey")
        try:
            probe_server(s)
        except subprocess.TimeoutExpired:
            raise Refuse("sshhost", detail="timeout")
        except RuntimeError as e:
            raise Refuse("inner", detail=str(e))
        finally:
            cpu_last.pop(s["id"], None)
            if not old:
                (SSH / f"known-{s['id']}").unlink(missing_ok=True)
    with lock:
        new = {**servers, s["id"]: s}
        write_private(SERVERS_FILE, list(new.values()))
        servers = new
    if old and any(old.get(k) != s[k] for k in ("host", "port", "user", "via")):
        close_ssh(old)
    inspect_server(s["id"])
    return {"ok": True, "id": s["id"]}


# Console: um terminal na página. Um CT abre direto pelo host, como root (`lxc-attach`), ou por SSH, quando alguém liga o SSH dele. VM e host, só por SSH;
# as máquinas remotas usam o acesso que já têm. Cada máquina pode ter várias conexões. Nenhuma senha é guardada: ou entra a chave do painel, ou o
# próprio ssh pede a senha na tela da console.
# No arquivo: [{"id": 101, "on": SSH ligado, "ssh": [{"cid", "host", "port", "user", "auth", "key"}]}]
CONSOLES_FILE = SETTINGS / "consoles.json"
MAX_CONSOLES = 12             # abertas ao mesmo tempo
DIRECT = "direto pelo host"
MAX_LOGINS = 20               # conexões por máquina
CID_RE = re.compile(r"[0-9a-f]{8}")
console_slots = threading.BoundedSemaphore(MAX_CONSOLES)


def clean_console(d, code="console"):
    host, port, user = d.get("host"), d.get("port"), d.get("user")
    if not (isinstance(host, str) and (not host.strip() or HOST_RE.fullmatch(host.strip())) and type(port) is int and 0 < port < 65536
            and isinstance(user, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9._-]{0,63}", user.strip()) and d.get("auth") in ("key", "password")):
        raise Refuse(code)
    return {"host": host.strip(), "port": port, "user": user.strip(), "auth": d["auth"]}


def clean_access(x):
    """Uma máquina do arquivo de consoles ou de um backup. Até 26/12/2026 cada uma tinha uma conexão só, solta no próprio registro."""
    if not isinstance(x, dict) or type(x.get("id")) is not int or not 0 <= x["id"] < EXT:
        raise Refuse("setfile")
    l, on = (x["ssh"], x.get("on")) if "ssh" in x else ([{**x, "cid": "00000000"}], True)
    if type(on) is not bool or not isinstance(l, list) or not 0 < len(l) <= MAX_LOGINS or not all(
            isinstance(c, dict) and isinstance(c.get("cid"), str) and CID_RE.fullmatch(c["cid"])
            and isinstance(c.get("key"), str) and KEY_RE.fullmatch(c["key"]) for c in l) or len({c["cid"] for c in l}) < len(l):
        raise Refuse("setfile")
    return {"id": x["id"], "on": on, "ssh": [{"cid": c["cid"], **clean_console(c, "setfile"), "key": c["key"]} for c in l]}


try:
    consoles = {c["id"]: clean_access(c) for c in json.loads(CONSOLES_FILE.read_text())}
except FileNotFoundError:
    consoles = {}


def console_guest(i):
    # 0 é o próprio host
    return next((g for g in state["guests"] if g["id"] == i), None) if i else {"type": "host", "ip": "127.0.0.1"}


def console_info(i, shell):
    """O que a tela precisa saber da console de uma máquina. `shell`: a pessoa pode abrir um CT como root, direto pelo host."""
    if i in servers:
        return {"ready": True}
    c, ct = consoles.get(i) or {"on": False, "ssh": []}, (console_guest(i) or {}).get("type") == "lxc"
    on = bool(c["ssh"]) and (c["on"] or not ct)
    return {"ready": on or ct and shell, "on": on, "direct": ct and shell, "ssh": [{k: v for k, v in x.items() if k != "key"} for x in c["ssh"]]}


def console_server(i, c):
    """Destino do SSH. Sem endereço escrito, vale o que a máquina tem agora."""
    g = console_guest(i)
    if not g:
        raise Refuse("noserver")
    host = c["host"] or (g.get("ip") or "").split("/")[0]
    if not HOST_RE.fullmatch(host or ""):
        raise Refuse("conhost")
    return {"id": f"c{i}-{c['cid']}", "host": host, "port": c["port"], "user": c["user"], "key": c.get("key")}


def console_open(i, cid, shell):
    """(comando, como entra) da console pedida. Sem `cid`, a única conexão que houver."""
    if i in servers:
        s = servers[i]
        return console_cmd(s, "key"), f"ssh={s['user']}@{s['host']}:{s['port']}"
    info = console_info(i, shell)
    if not info["ready"]:
        raise Refuse("noserver")
    if not info["on"]:
        return shell_cmd(i), DIRECT
    l = [c for c in consoles[i]["ssh"] if c["cid"] == cid or not cid]
    if len(l) != 1:
        raise Refuse("conpick" if l else "noserver")
    s = console_server(i, l[0])
    return console_cmd(s, l[0]["auth"]), f"ssh={s['user']}@{s['host']}:{s['port']}"


def save_access(i, change):
    """Troca o registro de uma máquina pelo que `change` devolver; sem nenhuma conexão, ele sai do arquivo."""
    global consoles
    with lock:
        c = change(consoles.get(i) or {"id": i, "on": False, "ssh": []})
        new = {k: v for k, v in consoles.items() if k != i}
        if c["ssh"]:
            new[i] = c
        write_private(CONSOLES_FILE, list(new.values()))
        consoles = new


def console_action(path, d):
    """Grava ou apaga uma conexão SSH de um CT, de uma VM ou do host (id 0), e liga ou desliga o SSH de um CT."""
    i, cid = d.get("id"), d.get("cid")
    has = consoles.get(i) if type(i) is int else None
    old = next((c for c in has["ssh"] if c["cid"] == cid), None) if has else None
    if type(i) is not int or not console_guest(i) or cid and not old:
        raise Refuse("noserver")
    if path.endswith("/ssh"):
        if type(d.get("on")) is not bool or not has:
            raise Refuse("noserver")
        save_access(i, lambda c: {**c, "on": d["on"]})
        return {"ok": True}
    if path.endswith("/apagar"):
        if not old:
            raise Refuse("noserver")
        save_access(i, lambda c: {**c, "ssh": [x for x in c["ssh"] if x["cid"] != cid]})
        (SSH / f"known-c{i}-{cid}").unlink(missing_ok=True)
        return {"ok": True}
    if not old and has and len(has["ssh"]) >= MAX_LOGINS:
        raise Refuse("loginlimit", max=MAX_LOGINS)
    c = {"cid": cid or secrets.token_hex(4), **clean_console(d)}
    s = console_server(i, c)
    public_key()
    c["key"] = s["key"] = scan_key(s)
    fp = fingerprint(c["key"])
    if c["key"] not in {x["key"] for x in (has["ssh"] if has and not old else [old] if old else [])}:
        if d.get("fingerprint") is None:
            return {"confirm": fp, "host": s["host"]}
        if d["fingerprint"] != fp:
            raise Refuse("sshkey")
    if c["auth"] == "key":
        try:
            ssh_run(s, "true")       # 255 = não entrou; qualquer outra resposta é da máquina, já do lado de dentro
        except (subprocess.TimeoutExpired, Refuse) as e:
            if not old:
                (SSH / f"known-{s['id']}").unlink(missing_ok=True)
            if isinstance(e, Refuse):
                raise
            raise Refuse("sshhost", detail="timeout")
        finally:
            close_ssh(s)
    # uma conexão nova já liga o SSH; mudar uma que existe não mexe nisso
    save_access(i, lambda a: {**a, "on": a["on"] or not old, "ssh": [c if x["cid"] == cid else x for x in a["ssh"]] if old else [*a["ssh"], c]})
    return {"ok": True, "cid": c["cid"]}


# O shell do root como num login: lê o /etc/passwd do CT, entra na pasta dele e carrega o perfil. Só `sh`, porque um CT mínimo não tem `getent` nem `su`.
LOGIN = """while IFS=: read -r u x n g c h s; do [ "$n" = 0 ] && break; done < /etc/passwd
case "$s" in ''|*/nologin|*/false) s=/bin/sh;; esac; [ -x "$s" ] || s=/bin/sh
export HOME="${h:-/root}" USER="${u:-root}" LOGNAME="${u:-root}" SHELL="$s"; cd "$HOME" 2>/dev/null || cd /; exec "$s" -l"""


def shell_cmd(i):
    return ["lxc-attach", "-n", str(i), "--clear-env", "--set-var", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "--set-var", "TERM=xterm-256color", "--", "/bin/sh", "-c", LOGIN]


def console_cmd(s, auth):
    o = {"BatchMode": "no", "ControlMaster": "no", "ControlPath": "none", "NumberOfPasswordPrompts": 3, "LogLevel": "ERROR", "ClearAllForwardings": "yes",
         "PreferredAuthentications": "publickey" if auth == "key" else "password,keyboard-interactive"}
    # no ssh vale a primeira opção que aparece; `-e none` desliga os comandos do próprio ssh (~C abriria túneis pelo host)
    return ["ssh", "-F", "/dev/null", "-tt", "-e", "none", *(x for k, v in o.items() for x in ("-o", f"{k}={v}")),
            *(a for a in ssh_args(s)[3:] if a != "-T"), "--", s["host"]]


class WebSocket:
    """O necessário do RFC 6455, numa thread só: a conexão TLS não aceita ler e escrever ao mesmo tempo em duas."""
    MAX = 1 << 20

    def __init__(self, sock):
        self.sock, self.buf, self.parts, self.kind = sock, b"", b"", 0

    def send(self, op, data=b""):
        n = len(data)
        head = bytes([0x80 | op]) + (bytes([n]) if n < 126 else b"\x7e" + struct.pack(">H", n) if n < 65536 else b"\x7f" + struct.pack(">Q", n))
        self.sock.sendall(head + data)

    def waiting(self):
        return bool(getattr(self.sock, "pending", int)())

    def read(self):
        """O que chegou, como [(tipo, dados)]; None quando a conexão acabou."""
        self.sock.settimeout(0)
        try:
            new = self.sock.recv(65536)
        except (BlockingIOError, ssl.SSLWantReadError):   # chegou só parte de um registro TLS
            return []
        finally:
            self.sock.settimeout(20)
        if not new:
            return None
        self.buf += new
        out = []
        while len(self.buf) >= 6:
            b, n, i = self.buf, self.buf[1] & 127, 2
            if n == 126:
                n, i = struct.unpack(">H", b[2:4])[0], 4
            elif n == 127:
                if len(b) < 10:
                    break
                n, i = struct.unpack(">Q", b[2:10])[0], 10
            if not b[1] & 128 or n > self.MAX or len(self.parts) > self.MAX:
                return None
            if len(b) < i + 4 + n:
                break
            key, data, op = b[i:i + 4], b[i + 4:i + 4 + n], b[0] & 15
            data = (int.from_bytes(data, "big") ^ int.from_bytes((key * (n // 4 + 1))[:n], "big")).to_bytes(n, "big")
            self.buf = b[i + 4 + n:]
            if op >= 8:
                out.append((op, data))
                continue
            self.kind, self.parts = op or self.kind, self.parts + data
            if b[0] & 128:
                out.append((self.kind, self.parts))
                self.parts = b""
        return out


def set_size(fd, d):
    cols, rows = d.get("cols"), d.get("rows")
    if type(cols) is int and type(rows) is int and 1 < cols <= 1000 and 1 < rows <= 1000:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def run_console(ws, cmd, size, still):
    """Liga o comando (ssh ou lxc-attach) à conexão até um dos dois acabar. `still` diz se quem abriu ainda pode estar aqui."""
    fd, tty = os.openpty()
    proc = None
    try:
        set_size(fd, size)
        # setsid -c dá um terminal próprio ao ssh; é nele que o pedido de senha aparece
        proc = subprocess.Popen(["setsid", "-c", *cmd], stdin=tty, stdout=tty, stderr=tty, env={
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "TERM": "xterm-256color", "LANG": "C.UTF-8"})
        os.close(tty)
        tty = None
        os.set_blocking(fd, False)
        todo, seen, asked, checked = b"", time.time(), time.time(), time.time()
        while True:
            # dados já decifrados pelo TLS não aparecem no select
            r = [ws.sock] if ws.waiting() else select.select([ws.sock, fd], [fd] if todo else [], [], 5)[0]
            now = time.time()
            if fd in r:
                try:
                    data = os.read(fd, 65536)
                except BlockingIOError:
                    data = None
                except OSError:      # o ssh terminou
                    data = b""
                if data == b"":
                    try:
                        code = proc.wait(5)
                    except subprocess.TimeoutExpired:
                        code = None
                    ws.send(1, json.dumps({"exit": code}).encode())
                    ws.send(8, struct.pack(">H", 1000))
                    return "fim"
                if data:
                    ws.send(2, data)
            if ws.sock in r:
                got = ws.read()
                if got is None:
                    return "janela fechada"
                seen = now
                for op, data in got:
                    if op == 2:
                        todo += data
                    elif op == 1:
                        try:
                            d = json.loads(data)
                        except ValueError:
                            d = None
                        if isinstance(d, dict):
                            set_size(fd, d)
                    elif op == 9:
                        ws.send(10, data)
                    elif op == 8:
                        return "janela fechada"
                if len(todo) > 4 * ws.MAX:
                    return "entrada demais"
            if todo:
                try:
                    todo = todo[os.write(fd, todo[:4096]):]
                except BlockingIOError:
                    pass
                except OSError:
                    todo = b""
            if now - asked > 20:
                ws.send(9)
                asked = now
            if now - seen > 70:
                return "sem resposta"
            if now - checked > 15:
                checked = now
                if not still():
                    ws.send(1, json.dumps({"error": "session"}).encode())
                    ws.send(8, struct.pack(">H", 1008))
                    return "login encerrado"
    finally:
        if tty is not None:
            os.close(tty)
        os.close(fd)                 # o ssh recebe SIGHUP
        if proc:
            try:
                proc.wait(3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


NOTES_FILE = SETTINGS / "avisos.json"   # avisos do usuário antes de desligar: {"101" ou "101/container" ou "*/container": {idioma: texto}}


def notes(code):
    try:
        return {"warn." + k: v.get(code) or next((x for c, x in v.items() if c[:2] == code[:2]), None) or v.get(DEFAULT_LANG) or next(iter(v.values()), "") for k, v in json.loads(NOTES_FILE.read_text()).items()}
    except FileNotFoundError:
        return {}
    except (ValueError, AttributeError) as e:
        print("avisos.json:", repr(e), file=sys.stderr, flush=True)
        return {}


def restore_settings(d):
    """Restaura temas e escolhas de serviços de um arquivo. Tudo ou nada: um item inválido recusa o arquivo inteiro.
    Temas, stacks e servidores que não estão no arquivo ficam; as escolhas de serviços passam a ser exatamente as do arquivo (se ele as tiver)."""
    global chosen, stacks, servers, consoles, apps, machines
    new, services, groups = d.get("themes"), d.get("services"), d.get("stacks", [])
    if not isinstance(new, list) or len(new) > MAX_THEMES or not (services is None or isinstance(services, dict) and len(services) <= 500):
        raise Refuse("setfile")
    for x in new:
        if not isinstance(x, dict) or not isinstance(x.get("id"), str) or not re.fullmatch(r"u-[0-9a-f]{12}", x["id"]):
            raise Refuse("setfile")
    new = {x["id"]: clean_theme(x, x["id"]) for x in new}
    if services is not None and not all(re.fullmatch(r"[1-9][0-9]{0,9}", v) and valid_services(l) for v, l in services.items()):
        raise Refuse("setfile")
    if not isinstance(groups, list) or len(groups) > MAX_STACKS or not all(
            isinstance(x, dict) and isinstance(x.get("id"), str) and re.fullmatch(r"s-[0-9a-f]{12}", x["id"]) for x in groups):
        raise Refuse("setfile")
    groups = {x["id"]: clean_stack(x, x["id"], "setfile") for x in groups}
    hosts = d.get("servers", [])
    if not isinstance(hosts, list) or len(hosts) > MAX_SERVERS or not all(
            isinstance(x, dict) and type(x.get("id")) is int and EXT <= x["id"] < 2 * EXT
            and isinstance(x.get("key"), str) and KEY_RE.fullmatch(x["key"]) for x in hosts):
        raise Refuse("setfile")
    hosts = {x["id"]: {"id": x["id"], **clean_server(x, "setfile"), "key": x["key"]} for x in hosts}
    access = d.get("consoles", [])
    if not isinstance(access, list) or len(access) > 1000:
        raise Refuse("setfile")
    access = {c["id"]: c for c in map(clean_access, access)}
    rhythm = clean_pace(d["pace"], "setfile") if d.get("pace") is not None else None
    shown = clean_apps(d["apps"]) if d.get("apps") is not None else NO_APPS
    seen = clean_watch(d["watch"], "setfile") if d.get("watch") is not None else None
    warm = clean_heat(d["heat"], "setfile") if d.get("heat") is not None else None
    ups = clean_updates(d["updates"], "setfile") if d.get("updates") is not None else None
    times = d.get("machines", {})
    if not isinstance(times, dict) or len(times) > 1000 or not all(re.fullmatch(r"[1-9][0-9]{0,9}", k) for k in times):
        raise Refuse("setfile")
    times = {int(k): clean_machine(int(k), v, "setfile") for k, v in times.items()}
    with lock:
        merged = {**groups, **{x["id"]: x for x in stacks if x["id"] not in groups}}   # na ordem do arquivo
        if len(merged) > MAX_STACKS:
            raise Refuse("stacklimit", max=MAX_STACKS)
        one_schedule([*(x for x in merged.values() if x["id"] not in groups), *groups.values()])
        if len({*servers, *hosts}) > MAX_SERVERS:
            raise Refuse("serverlimit", max=MAX_SERVERS)
        spots, ids = {*map(spot, shown["apps"])}, {x["id"] for l in shown.values() for x in l}   # a mesma porta: vale o do arquivo
        shown = fits({"groups": shown["groups"] + [g for g in apps["groups"] if g["id"] not in ids], "apps": shown["apps"] + [x for x in apps["apps"] if x["id"] not in ids and spot(x) not in spots]})
        themes = {**{x["id"]: x for x in read_themes()}, **new}
        if len(themes) > MAX_THEMES:
            raise Refuse("themelimit", max=MAX_THEMES)
        write_private(THEMES_FILE, list(themes.values()))
        if services is not None:
            services = {v: sorted(set(l)) for v, l in services.items()}
            write_private(SERVICES_FILE, services)
            chosen = services
        if hosts:
            allhosts = {**servers, **hosts}
            write_private(SERVERS_FILE, list(allhosts.values()))
            servers = allhosts
        if access:
            access = {**consoles, **access}
            write_private(CONSOLES_FILE, list(access.values()))
            consoles = access
        if groups:
            write_private(STACKS_FILE, list(merged.values()))
            stacks = list(merged.values())
        if shown != apps:
            write_private(APPS_FILE, shown)
            apps = shown
        if times:
            times = {**machines, **times}
            write_private(MACHINES_FILE, {str(k): v for k, v in times.items()})
            machines = times
    if rhythm:
        save_pace(rhythm)
    if seen:
        save_watch(seen)
    if ups:
        save_updates(ups)
    if warm:
        save_heat(warm)
    wake.set()


def sid(token):
    return hashlib.sha256(token.encode()).hexdigest()


def save_sessions():
    now = time.time()
    for k in [k for k, s in sessions.items() if s["exp"] < now]:
        del sessions[k]
    SESSIONS.parent.mkdir(mode=0o700, exist_ok=True)
    write_private(SESSIONS, sessions)


def new_session(user):
    token = secrets.token_urlsafe(32)
    sessions[sid(token)] = {"user": user, "exp": time.time() + DAYS * 86400}
    save_sessions()
    return token


def privs(user, cache={}):
    """Permissões do usuário no Proxmox: (sobre as máquinas, sobre o host, sobre as redes, sobre os storages, sobre tudo). Confere de novo a cada 30 s."""
    got, when = cache.get(user, ((frozenset(),) * 5, 0))
    if time.time() - when > 30:
        try:
            p = pve("GET", "/access/permissions?" + urlencode({"userid": user})) or {}
            has = lambda *paths: frozenset(k for k, v in next((p[x] for x in paths if p.get(x)), {}).items() if v)
            got = has("/vms", "/"), has(f"/nodes/{NODE}", "/nodes", "/"), has("/sdn/zones", "/sdn", "/"), has("/storage", "/"), has("/")
        except (PveError, OSError):
            pass  # API fora do ar: vale a última resposta (sem resposta anterior, não entra)
        cache[user] = (got, time.time())
    return got


# ---------- processos (a janela no estilo do htop) ----------
# CT e host: lidos do /proc do host, sem entrar na máquina. VM: pelo agente. Servidor de fora: pelo SSH já cadastrado.
PROCS = r"""LC_ALL=C; export LC_ALL
if [ -r /proc/1/stat ]; then
  echo "L|$(getconf CLK_TCK 2>/dev/null || echo 100)|$(getconf PAGESIZE 2>/dev/null || echo 4096)"; cat /proc/uptime
  cat /proc/[0-9]*/stat 2>/dev/null; echo ==
  ps -ww -eo pid=,user:32=,args= 2>/dev/null || ps -o pid,user,args
else
  echo "B|100|4096"; ps -axww -o pid= -o ppid= -o user= -o %cpu= -o rss= -o state= -o etime= -o time= -o args= || exit 1
  echo ==; ps -axww -o pid= -o comm=
fi
"""
TICK = os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")
proc_last = {}    # máquina -> (hora da leitura, segundos no relógio da máquina, {(pid, início): tiques}, resposta)
proc_locks = {}
proc_guard = threading.Lock()


def stat_line(text):
    """Os campos de /proc/PID/stat. O nome fica entre parênteses e pode ter espaços e parênteses."""
    a, b = text.find("("), text.rfind(")")
    f = text[b + 1:].split()
    return {"pid": int(text[:a]), "comm": text[a + 1:b], "state": f[0], "ppid": int(f[1]), "ticks": int(f[11]) + int(f[12]), "threads": int(f[17]), "start": int(f[19]), "pages": int(f[21])}


def proc_name(cmd, comm):
    """O nome curto: "nginx: worker process" -> nginx, "/usr/bin/python3 x.py" -> python3."""
    return (cmd.split() or [""])[0].rsplit("/", 1)[-1].strip(":-()") or comm


def small_file(path, limit=1 << 20):
    """Arquivo de dentro de um CT: só arquivo comum e pequeno, sem seguir atalho nem travar num pipe."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return ""
    with os.fdopen(fd, "rb") as f:
        return f.read(limit).decode(errors="replace") if stat.S_ISREG(os.fstat(fd).st_mode) else ""


def user_names(text):
    return {int(p[2]): p[0][:32] for p in (l.split(":") for l in text.splitlines()) if len(p) > 3 and p[2].isdigit()}


docker_seen = {}   # CT -> (hora, {id do container: nome})


def unit_of(cgroup):
    """De quem é o processo, pelo cgroup: (id do container, None) ou (None, nome do serviço)."""
    if m := re.search(r"(?:^|[/-])([0-9a-f]{64})(?:\.scope)?(?:/|$)", cgroup):
        return m[1], None
    m = re.search(r"/([^/]+)\.service(?:/|$)", cgroup)
    return None, m[1] if m else None


def docker_names(vmid, ids):
    """Nomes dos containers de um CT. Só pergunta ao Docker quando aparece um id novo ou a cada minuto."""
    at, names = docker_seen.get(vmid, (0, {}))
    age = time.time() - at
    if ids and (age > 60 or age > 5 and not ids <= set(names)):
        try:
            r = pct(vmid, "docker", "ps", "--no-trunc", "--format", "{{.ID}} {{.Names}}", timeout=8)
            names = dict(l.split(" ", 1) for l in r.stdout.splitlines() if " " in l) or names
        except (OSError, subprocess.TimeoutExpired):
            pass
        docker_seen[vmid] = (time.time(), names)
    return names


def ct_pids(vmid):
    """{pid: cgroup} de tudo o que roda no CT."""
    pids = {}
    for d, _, files in os.walk(f"/sys/fs/cgroup/lxc/{vmid}"):
        if "cgroup.procs" in files:
            try:
                pids.update(dict.fromkeys(Path(d, "cgroup.procs").read_text().split(), d))
            except OSError:
                pass    # o serviço acabou no meio da leitura
    return pids


def local_procs(vmid):
    """Os processos do host (0) ou de um CT, como a própria máquina os vê: número e usuário de dentro dela."""
    ids, names, first = [], {}, None
    pids = ct_pids(vmid) if vmid else [x for x in os.listdir("/proc") if x.isdigit()]
    if vmid and pids:
        first = next(iter(pids))
        try:
            ids = [tuple(map(int, l.split())) for l in Path("/proc", first, "uid_map").read_text().splitlines()]
        except (OSError, ValueError):
            pass
        names = user_names(small_file(f"/proc/{first}/root/etc/passwd"))
    elif not vmid:
        names = user_names(small_file("/etc/passwd"))
    rows = []
    for pid in pids:
        try:
            d = Path("/proc", pid)
            r = stat_line((d / "stat").read_text(errors="replace"))
            if not vmid and 2 in (r["pid"], r["ppid"]):
                continue    # tarefas do kernel, que o htop também esconde
            st = (d / "status").read_text(errors="replace")
            uid = int(re.search(r"^Uid:\s+\d+\s+(\d+)", st, re.M)[1])
            cmd = (d / "cmdline").read_bytes()[:2000].replace(b"\0", b" ").decode(errors="replace").strip()
            group = pids[pid] if vmid else (d / "cgroup").read_text().strip()
            where = re.search(r"/(?:lxc/|qemu\.slice/)(\d+)", group) if not vmid else None
            box, unit = unit_of(group)
        except (OSError, ValueError, TypeError, IndexError):
            continue        # acabou no meio da leitura
        if vmid:
            uid = next((i + uid - o for i, o, n in ids if o <= uid < o + n), uid)
            m = re.search(r"^NSpid:\s+\d+\s+(\d+)", st, re.M)
            r["show"] = int(m[1]) if m else r["pid"]
        rows.append({**r, "user": names.get(uid, str(uid)), "cmd": cmd, "rss": r["pages"] * PAGE, "where": int(where[1]) if where else None, "box": box, "unit": unit})
    boxes = docker_names(vmid, {r["box"] for r in rows if r["box"]}) if vmid else {k: v for _, n in list(docker_seen.values()) for k, v in n.items()}
    for r in rows:
        if r["box"]:
            r["unit"] = boxes.get(r["box"])
    show = {r["pid"]: r.get("show", r["pid"]) for r in rows}
    for r in rows:
        r["parent"] = show.get(r["ppid"], 0)
    return time.clock_gettime(time.CLOCK_BOOTTIME), TICK, rows


def seconds(text):
    """[[dd-]hh:]mm:ss[.cc] em segundos."""
    d, _, t = text.rpartition("-")
    n = 0
    for x in t.split(":"):
        n = n * 60 + float(x.replace(",", "."))
    return n + int(d or 0) * 86400


def text_procs(text):
    """A saída de PROCS: (relógio da máquina, tiques por segundo, processos). Fora do Linux o próprio ps dá a CPU."""
    head, _, rest = text.partition("\n")
    kind, tick, page = head.split("|")
    a, _, b = rest.partition("\n==\n")
    rows = []
    if kind == "B":
        comm = dict(l.split(None, 1) for l in b.splitlines() if len(l.split(None, 1)) == 2)
        for l in a.splitlines():
            f = l.split(None, 8)
            if len(f) < 8 or not f[0].isdigit():
                continue
            name = comm.get(f[0], "").strip()
            if f[1] == "0" and (f[8:] or ["["])[0].startswith("["):
                continue    # tarefas do kernel do BSD; "idle" é CPU livre, não uso
            rows.append({"show": int(f[0]), "parent": int(f[1]), "user": f[2], "cpu": float(f[3].replace(",", ".")), "rss": int(f[4]) * 1024, "state": f[5][:1], "threads": None,
                         "age": seconds(f[6]), "time": seconds(f[7]), "cmd": (f[8] if len(f) > 8 else name)[:2000], "name": name.rsplit("/", 1)[-1] or f[7]})
        return None, 0, rows
    up, _, a = a.partition("\n")
    more = {f[0]: f for f in (l.split(None, 2) for l in b.splitlines()) if len(f) > 1}
    for l in a.splitlines():
        try:
            r = stat_line(l)
        except (ValueError, IndexError):
            continue
        if 2 in (r["pid"], r["ppid"]) and r["pages"] == 0:
            continue
        f = more.get(str(r["pid"]))
        if f:               # sem ela, já tinha acabado (ou é o próprio cat)
            rows.append({**r, "parent": r["ppid"], "user": f[1], "cmd": (f[2] if len(f) > 2 else "")[:2000], "rss": r["pages"] * int(page), "where": None})
    return float(up.split()[0]), int(tick), rows


def read_procs(vmid):
    g = console_guest(vmid)
    if vmid in servers:
        r = ssh_run(servers[vmid], "sh", "-c", PROCS)
        text = r.stdout
    elif not g:
        raise Refuse("noguest")
    elif vmid and g["status"] != "running":
        raise Refuse("notrunning")
    elif g["type"] != "qemu":
        return local_procs(vmid)
    else:
        r = subprocess.run(["qm", "guest", "exec", str(vmid), "--timeout", "15", "--", "sh", "-c", PROCS], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=25)
        try:
            text = json.loads(r.stdout).get("out-data", "")
        except ValueError:
            raise Refuse("procagent") from None
    try:
        return text_procs(text)
    except (ValueError, IndexError):
        raise Refuse("noprocs") from None


def cpu_of(rows, before, passed, tick, clock):
    """CPU de cada processo desde a leitura anterior; 100 = um núcleo inteiro, como no htop."""
    for r in rows:
        if "cpu" in r:
            continue
        old = before.get((r["pid"], r["start"]))
        if old is None:     # nasceu depois da leitura anterior: tudo o que gastou foi agora
            old = 0 if clock - r["start"] / tick <= passed + .1 else r["ticks"]
        r["cpu"] = max(0, r["ticks"] - old) / tick / passed * 100 if passed > 0 else 0


def processes(vmid):
    with proc_guard:
        lock = proc_locks.setdefault(vmid, threading.Lock())
    with lock:
        last = proc_last.get(vmid)
        if last and time.time() - last[0] < 1:
            return last[3]  # outra janela acabou de pedir
        clock, tick, rows = read_procs(vmid)
        ticks = lambda: {(r["pid"], r["start"]): r["ticks"] for r in rows} if tick else {}
        if tick:
            if not last or time.time() - last[0] > 30:     # a CPU é a diferença entre duas leituras
                before, since = ticks(), clock
                time.sleep(.8)
                clock, tick, rows = read_procs(vmid)
            else:
                since, before = last[1:3]
            cpu_of(rows, before, clock - since, tick, clock)
        now = time.time()
        # `units`: dá para saber de que container ou serviço é cada processo? Só nos CTs, lidos direto do host
        out = {"now": now, "units": (console_guest(vmid) or {}).get("type") in ("lxc", "host"), "every": 3 if vmid < EXT and (console_guest(vmid) or {}).get("type") != "qemu" else 6,
               "rows": [{"pid": r.get("show", r.get("pid")), "ppid": r["parent"], "user": r["user"], "cpu": round(r["cpu"], 1), "mem": r["rss"], "threads": r["threads"], "state": r["state"],
                         "time": round(r["ticks"] / tick if tick else r["time"], 1), "start": round(now - (clock - r["start"] / tick if tick else r["age"])),
                         "name": r.get("name") or proc_name(r["cmd"], r["comm"]), "cmd": r["cmd"] or f"[{r.get('comm', '')}]", "where": r.get("where"), "unit": r.get("unit"), "kind": "docker" if r.get("box") else "service" if r.get("unit") else None} for r in rows]}
        proc_last[vmid] = (now, clock, ticks(), out)
        return out


def can_manage(user):
    """O usuário ainda administra as VMs no Proxmox?"""
    return NEEDED <= privs(user)[0]


# o que o painel faz como root: só para quem tem a mesma permissão no Proxmox
EXTRA = {"cpu": (0, "VM.Config.CPU"), "boot": (0, "VM.Config.Options"), "restart": (1, "Sys.PowerMgmt"), "drives": (1, "Sys.Modify", 3, "Datastore.Allocate"),
         "updates": (1, "Sys.Modify"), "upgrade": (4, "Sys.Modify", 4, "Sys.Console"),
         "ram": (0, "VM.Config.Memory"), "net": (0, "VM.Config.Network"), "bridge": (2, "SDN.Use"), "disk": (0, "VM.Config.Disk"), "move": (0, "VM.Config.Disk", 3, "Datastore.AllocateSpace"),
         "inside": (0, "VM.GuestAgent.Unrestricted"), "shell": (0, "VM.GuestAgent.Unrestricted"), "notes": (0, "VM.Config.Options"),
         "snapshot": (0, "VM.Snapshot"), "backup": (0, "VM.Backup", 3, "Datastore.AllocateSpace"),
         "clone": (0, "VM.Clone", 0, "VM.Allocate", 3, "Datastore.AllocateSpace"), "restore": (0, "VM.Allocate", 0, "VM.Backup", 3, "Datastore.AllocateSpace"),
         "jobs": (4, "Sys.Modify", 3, "Datastore.Allocate"), "jobrun": (0, "VM.Backup", 3, "Datastore.AllocateSpace", 3, "Datastore.Allocate", 4, "Sys.Modify")}


def may(user):
    p = privs(user)
    return {k: all(priv in p[i] for i, priv in zip(x[::2], x[1::2])) for k, x in EXTRA.items()}


def require(user, what):
    if not may(user)[what]:
        raise Refuse("forbidden", priv=", ".join(EXTRA[what][1::2]))


def check_fails(ip):
    now = time.time()
    for k in [k for k, v in fails.items() if v[-1] < now - FAIL_WINDOW]:
        del fails[k]
    if len([x for x in fails.get(ip, []) if x > now - FAIL_WINDOW]) >= MAX_FAILS:
        raise Refuse("blocked")


REALM_RE = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,31}")
realm_cache = (0, [])


def realms():
    """Formas de entrar que o Proxmox oferece agora (a mesma lista da tela de login dele). Nada fixo aqui."""
    global realm_cache
    if time.time() - realm_cache[0] > 15:
        try:
            l = [{"id": r["realm"], "name": r.get("comment") or r["realm"], "type": r["type"], "web": r["type"] == "openid",
                  "default": bool(r.get("default"))} for r in pve("GET", "/access/domains", token=False) if REALM_RE.fullmatch(r["realm"])]
        except (PveError, OSError) as e:
            raise Refuse("proxmox", detail=str(e))
        realm_cache = (time.time(), sorted(l, key=lambda r: (not r["default"], r["type"] != "pam", r["type"] != "pve", r["id"])))
    return realm_cache[1]


def login_password(ip, user, password, realm):
    """Usuário e senha em qualquer realm que não seja OpenID. Chamar com auth_lock."""
    check_fails(ip)
    if realm not in {r["id"] for r in realms() if not r["web"]}:
        raise Refuse("realm")
    user = user.strip().removesuffix("@" + realm)
    d = None
    if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}", user):
        try:
            d = pve("POST", "/access/ticket", {"username": user, "realm": realm, "password": password}, token=False)
        except PveError as e:
            if e.status not in (400, 401):
                raise Refuse("proxmox", detail=str(e))
    # LDAP e AD podem devolver o nome com outra caixa; o que vale é o que o Proxmox confirmou
    if not d or d.get("username", "").lower() != f"{user}@{realm}".lower():
        fails.setdefault(ip, []).append(time.time())
        raise Refuse("login")
    if d.get("NeedTFA"):
        raise Refuse("tfa")
    fails.pop(ip, None)
    return d["username"]


def login_openid(code, state):
    try:
        d = pve("POST", "/access/openid/login", {"code": code, "state": state, "redirect-url": CALLBACK}, token=False)
    except PveError:
        raise Refuse("openid")
    if d.get("NeedTFA"):
        raise Refuse("tfa")
    return d["username"]


RESUMABLE = ("paused", "suspended", "prelaunch", "io-error")   # estados do QEMU de que o `resume` tira a VM
POWER = {"lxc": ("start", "shutdown", "reboot"),
         "qemu": ("start", "shutdown", "reboot", "suspend", "resume", "hibernate", "stop")}


def can_hibernate(vmid):
    """O estado de um dispositivo PCI repassado não pode ser salvo em disco."""
    try:
        conf = Path(f"/etc/pve/qemu-server/{vmid}.conf").read_text().split("\n[", 1)[0]
    except OSError:
        return False
    return not re.search(r"^hostpci\d+:", conf, re.M)


def hibernate(vmid):
    # Como root e fora do serviço do painel: o token não precisa de permissão para criar discos,
    # e reiniciar o painel não interrompe a gravação da RAM.
    done = []

    def go():
        r = subprocess.run(["systemd-run", "--quiet", "--collect", "--wait", "--pipe", "qm", "suspend", str(vmid), "--todisk", "1"],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace")
        done.append(r)
        if r.returncode:
            print(f"hibernar vmid={vmid}: {r.stderr.strip()[-300:]}", flush=True)
        wake.set()
    th = threading.Thread(target=go, daemon=True)
    th.start()
    th.join(4)   # erro de configuração ou de espaço aparece logo; a gravação segue sozinha
    if done and done[0].returncode:
        raise Refuse("proxmox", detail=((done[0].stderr.strip().splitlines() or ["?"])[-1])[:300])


def abort_reboot(vmid):
    """Um reinício que a VM ignora segura a trava dela; o `stop` do Proxmox só cancela sozinho os desligamentos."""
    for t in pve("GET", f"/nodes/{NODE}/tasks?vmid={vmid}&source=active&typefilter=qmreboot"):
        try:
            pve("DELETE", f"/nodes/{NODE}/tasks/{quote(t['upid'], safe='')}")
        except PveError as e:   # tarefa de outro usuário, ou que terminou agora
            print(f"cancelar reinício vmid={vmid}: {e}", flush=True)


def guest_action(vmid, action):
    with lock:
        g = next((g for g in state["guests"] if g["id"] == vmid), None)
    if not g:
        raise Refuse("noguest")
    if action not in POWER[g["type"]]:
        raise Refuse("action")
    base = f"/nodes/{NODE}/{g['type']}/{vmid}"
    cur = pve("GET", base + "/status/current")  # estado real, não o do cache
    lk = cur.get("lock")
    if lk and not (lk == "suspended" and action == "start"):
        raise Refuse("locked", lock=lk)
    running = cur["status"] == "running"
    paused = running and cur.get("qmpstatus", "running") != "running"
    if action == "start" and paused:
        action = "resume"
    if action == "start":
        if running:
            raise Refuse("running")
    elif not running:
        raise Refuse("stopped")
    elif action == "resume":
        if not paused:
            raise Refuse("running")
    elif paused and action != "stop":
        raise Refuse("paused")
    if action == "hibernate":
        return hibernate(vmid)
    data = {}
    if g["type"] == "lxc" and action == "shutdown":
        data = {"timeout": 180, "forceStop": 1}   # encerra normalmente; só força se o sistema não responder em 3 minutos
    if action == "stop":
        abort_reboot(vmid)
        try:   # vale também com um desligamento em andamento que a VM ignora
            return pve("POST", base + "/status/stop", {"overrule-shutdown": 1})
        except PveError as e:
            if e.status != 400:   # Proxmox antigo não conhece a opção
                raise
    pve("POST", f"{base}/status/{action}", data)


def set_cpu(vmid, d):
    """Cores de um CT (na hora) ou cores e sockets de uma VM (ligada, só depois de desligar)."""
    with lock:
        g = next((g for g in state["guests"] if g["id"] == vmid), None)
    if not g:
        raise Refuse("noguest")
    cores, sockets = d.get("cores"), d.get("sockets", 1) if g["type"] == "qemu" else 1
    top = pve("GET", f"/nodes/{NODE}/status")["cpuinfo"]["cpus"]   # uma VM com mais que isso nem liga
    if type(cores) is not int or type(sockets) is not int or cores < 1 or sockets < 1 or cores * sockets > top:
        raise Refuse("cpu", max=top)
    if g["lock"]:
        raise Refuse("locked", lock=g["lock"])
    if g["type"] == "lxc":
        return as_root("set", f"/nodes/{NODE}/lxc/{vmid}/config", cores=cores)
    hot = read_conf("qemu", vmid)[0].get("vcpus", "")
    if hot.isdigit() and int(hot) > cores * sockets:
        raise Refuse("vcpus", n=int(hot))
    as_root("set", f"/nodes/{NODE}/qemu/{vmid}/config", cores=cores, sockets=sockets)


def editable(vmid):
    with lock:
        g = next((g for g in state["guests"] if g["id"] == vmid), None)
    if not g:
        raise Refuse("noguest")
    if g["lock"]:
        raise Refuse("locked", lock=g["lock"])
    return g, f"/nodes/{NODE}/{g['type']}/{vmid}/config"


def set_memory(vmid, d):
    """RAM e swap de um CT (na hora) ou RAM de uma VM (ligada, só depois de desligar). Em MB."""
    g, path = editable(vmid)
    top, mem, swap = state["node"]["maxmem"] >> 20, d.get("memory"), d.get("swap")
    if type(mem) is not int or not 16 <= mem <= top:
        raise Refuse("ram", max=top)
    if g["type"] == "lxc":
        if type(swap) is not int or not 0 <= swap <= 1 << 20:
            raise Refuse("ram", max=top)
        used = ct_memory(vmid) if g["status"] == "running" else (0, 0)
        for have, want, code in ((used[0], mem, "ramused"), (used[1], swap, "swapused")):
            if have and want << 20 < have:   # o kernel encerraria processos para caber
                raise Refuse(code, used=-(-have >> 20))
        return as_root("set", path, memory=mem, swap=swap)
    balloon = merged(*read_conf("qemu", vmid)).get("balloon", "")
    as_root("set", path, memory=mem, **({"balloon": mem} if balloon.isdigit() and int(balloon) > mem else {}))


def check_ip(vmid, ip, gw, old):
    """Endereço IPv4 de um CT: "dhcp", "manual" ou "10.0.0.5/24"; o gateway só acompanha um endereço fixo."""
    if ip in ("dhcp", "manual"):
        return
    try:
        if not re.fullmatch(r"[\d.]+/\d+", ip or ""):
            raise ValueError
        i = ipaddress.IPv4Interface(ip)
        if i.network.prefixlen < 31 and i.ip in (i.network.network_address, i.network.broadcast_address):
            raise ValueError
    except ValueError:
        raise Refuse("ip")
    if gw and gw != old.get("gw"):   # um gateway de fora da rede que já funciona fica como está
        try:
            if ipaddress.IPv4Address(gw) not in i.network or gw == str(i.ip):
                raise ValueError
        except ValueError:
            raise Refuse("gw")
    with lock:
        others = [g for g in state["guests"] if g["type"] == "lxc" and g["id"] != vmid]
    for g in others:
        for k, v in merged(*read_conf("lxc", g["id"])).items():
            if re.fullmatch(r"net\d+", k) and dict(options(v)).get("ip", "").split("/")[0] == str(i.ip) and ip != old.get("ip"):
                raise Refuse("ipused", name=f"{g['id']} ({g['name']})")
    if str(i.ip) != old.get("ip", "").split("/")[0] and answers(str(i.ip)):
        raise Refuse("iplive", ip=str(i.ip))


def answers(ip):
    """Alguém na rede já responde por este endereço?"""
    return subprocess.run(["ping", "-c1", "-W1", "-n", ip], capture_output=True, timeout=10).returncode == 0


def set_net(vmid, d, may_bridge=True):
    """Muda uma placa de rede sem perder o que a tela não mostra (MAC, MTU, IPv6, limite...)."""
    g, path = editable(vmid)
    key, raw = d.get("net"), None
    if isinstance(key, str) and re.fullmatch(r"net\d+", key):
        raw = merged(*read_conf(g["type"], vmid)).get(key)
    if raw is None:
        raise Refuse("nonet")
    if d.get("was") != raw:
        raise Refuse("changed")
    old, vlan, bridge = dict(options(raw)), d.get("vlan"), d.get("bridge")
    if bridge != old.get("bridge") and bridge not in bridges():
        raise Refuse("bridge")
    if vlan is not None and (type(vlan) is not int or not 1 <= vlan <= 4094):
        raise Refuse("vlan")
    new = {"bridge": bridge, "tag": vlan and str(vlan), "firewall": "1" if d.get("firewall") is True else None}
    if not may_bridge and (bridge != old.get("bridge") or new["tag"] != old.get("tag")):
        raise Refuse("forbidden", priv="SDN.Use")
    if g["type"] == "lxc":
        ip, gw = d.get("ip"), d.get("gw") or None
        check_ip(vmid, ip, gw, old)
        new.update(ip=None if ip == "manual" and "ip" not in old else ip, gw=gw if "/" in ip else None)
    out = [(k, new.pop(k) if k in new else v) for k, v in options(raw)]
    out += new.items()
    try:
        as_root("set", path, **{key: ",".join(f"{k}={v}" if k else v for k, v in out if v is not None)})
    except Refuse:   # o Proxmox recusa trocar com a VM ligada, mas guarda a mudança para a próxima partida
        if g["type"] == "qemu" and read_conf("qemu", vmid)[0].get(key) == raw and key in read_conf("qemu", vmid)[1]:
            as_root("set", path, revert=key)
        raise


def read_notes(vmid):
    with lock:
        g = next((g for g in state["guests"] if g["id"] == vmid), None)
    if not g:
        raise Refuse("noguest")
    c = pve("GET", f"/nodes/{NODE}/{g['type']}/{vmid}/config")
    return {"text": c.get("description", ""), "digest": c.get("digest")}


def set_notes(vmid, d):
    """O `digest` é a versão que a pessoa leu: se a configuração mudou depois disso, o Proxmox recusa."""
    _, path = editable(vmid)
    text, digest = d.get("text"), d.get("digest")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{1,64}", digest):
        raise Refuse("invalid")
    if not isinstance(text, str) or len(text.encode()) > 8192 or "\0" in text:
        raise Refuse("notes")
    as_root("set", path, digest=digest, **({"description": text} if text.strip() else {"delete": "description"}))


UPID_RE = re.compile(r"UPID:[A-Za-z0-9-]+:[0-9A-F]+:[0-9A-F]+:[0-9A-F]+:\w+:(\d*):[^:/\s]+:")


def read_tasks(vmid):
    """Últimas tarefas de uma máquina no Proxmox, as em andamento primeiro."""
    if not any(g["id"] == vmid for g in state["guests"]):
        raise Refuse("noguest")
    l = pve("GET", f"/nodes/{NODE}/tasks?" + urlencode({"vmid": vmid, "source": "all", "limit": 50}))
    return sorted(({"upid": x["upid"], "type": x["type"], "user": x["user"], "start": x["starttime"], "end": x.get("endtime"),
                    "status": x.get("status") if x.get("endtime") else None} for x in l), key=lambda x: (x["end"] is not None, -x["start"]))


def fix_text(t):
    """O Proxmox devolve os acentos dos logs como se fossem Latin-1 ("atÃ©")."""
    try:
        return t.encode("latin-1").decode()
    except UnicodeError:
        return t


def read_task(upid):
    if not UPID_RE.fullmatch(upid):
        raise Refuse("invalid")
    base = f"/nodes/{NODE}/tasks/{quote(upid, safe='')}"
    info, start = pve("GET", base + "/status"), 0
    lines = []
    while len(lines) < 20000:
        part = pve("GET", f"{base}/log?start={start}&limit=1000")
        lines += [fix_text(x["t"]) for x in part]
        start += len(part)
        if len(part) < 1000:
            break
    return {"running": info["status"] == "running", "status": info.get("exitstatus"), "lines": lines}


# Tarefas longas (backup, clone, restauração, snapshot): rodam como root num serviço à parte do systemd, para que
# reiniciar o painel não as interrompa. O andamento e o log ficam nas tarefas do próprio Proxmox.
work, work_lock = {}, threading.Lock()   # id -> {"vmid","what","new","start","end","error","user"}


def step(method, path, **opts):
    return ["pvesh", method, f"/nodes/{NODE}/{path}", *(x for k, v in opts.items() if v is not None for i in (v if isinstance(v, list) else [v]) for x in ("--" + k, str(i)))]


# Roda os passos em ordem, fora do painel. O `pvesh` devolve 0 mesmo quando a tarefa falha: o que vale é o resultado que
# o Proxmox guardou dela. Uma trava ocupada (ele a segura até 1 min depois de voltar um snapshot) quer dizer que nada começou.
RUNNER = r"""
import json, os, re, subprocess, sys, time
def run(step, wait=120, busy="can't lock file"):
    end = time.time() + wait
    while True:
        r = subprocess.run(step, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        ids, why = re.findall(r"UPID:[^\s\"]+", r.stdout), ""
        if r.returncode:
            why = r.stdout[-3000:]
        elif ids:
            q = subprocess.run(["pvesh", "get", "/nodes/%s/tasks/%s/status" % (ids[-1].split(":")[1], ids[-1]), "--output-format", "json"], stdin=subprocess.DEVNULL, capture_output=True, text=True)
            status = json.loads(q.stdout).get("exitstatus", "?") if q.returncode == 0 else q.stderr
            why = "" if status == "OK" or status.startswith("WARNINGS") else re.sub(r".*UPID:.*\n?", "", r.stdout[-3000:]) + status
        if re.search(busy, why) and time.time() < end:
            time.sleep(5)
            continue
        return why

steps, folders = json.loads(sys.argv[1]), json.loads(sys.argv[2]) if len(sys.argv) > 2 else None
if not folders:
    for step in steps:
        why = run(step)
        if why:
            print(why)
            sys.exit(1)
    sys.exit(0)

# Container com pastas do host: o Proxmox não faz snapshot com elas. Desliga, tira as pastas, roda os passos, põe as pastas
# de volta e religa se estava ligado. A lista vai para um arquivo antes de sair da configuração, e só some depois de voltar:
# sem as pastas o container não é ligado, porque os programas dele começariam com os dados vazios.
base, keep = folders["path"], folders["file"]
def get(what):
    r = subprocess.run(["pvesh", "get", base + what, "--output-format", "json"], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(r.stderr[-3000:])
    return json.loads(r.stdout)
def binds():
    return {k: v for k, v in get("/config").items() if re.fullmatch(r"mp\d+", k) and v.startswith("/")}
def place(v):
    return re.search(r"(?:^|,)mp=([^,]+)", v)[1]
def is_on():
    return get("/status/current")["status"] != "stopped"
def save(d):
    with open(keep + ".new", "w") as f:
        json.dump(d, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(keep + ".new", keep)
def put_back(old):
    conf = get("/config")
    there, free, new = {place(v) for v in binds().values()}, (n for n in ("mp%d" % i for i in range(256)) if n not in conf and n not in old["mps"]), {}
    for k, v in old["mps"].items():
        if place(v) not in there:
            new[k if k not in conf else next(free)] = v
    return run(["pvesh", "set", base + "/config", *(x for k, v in new.items() for x in ("--" + k, v))], 1800, "can't lock file|is locked") if new else ""

errors, old = [], None
try:
    if os.path.exists(keep):   # uma vez anterior parou no meio
        old = json.load(open(keep))
    on = is_on()
    was = on or bool(old and old["on"])
    why = run(["pvesh", "create", base + "/status/shutdown", "--timeout", "180", "--forceStop", "1"]) if on else ""
    if not why:
        mps = binds()
        old = {"on": was, "mps": {**(old["mps"] if old else {}), **mps}}
        save(old)
        why = run(["pvesh", "set", base + "/config", "--delete", ",".join(mps)]) if steps and mps else ""
    for step in steps:
        why = why or run(step)
    if why:
        errors.append(why)
except Exception as e:
    errors.append(str(e) or type(e).__name__)
try:
    why = put_back(old) if old else ""
    if why:
        errors.append(why.strip() + "\n@folders " + keep)
    else:
        if old:
            os.unlink(keep)
        if (old["on"] if old else on) and not is_on():
            why = run(["pvesh", "create", base + "/status/start"], 1800, "can't lock file|is locked")
            if why:
                errors.append(why)
except Exception as e:
    errors.append((str(e) or type(e).__name__) + ("\n@folders " + keep if os.path.exists(keep) else ""))
if errors:
    print("\n".join(errors))
    sys.exit(1)
"""


def long_task(vmid, what, steps, new=None, folders=None, **more):
    wid, out = secrets.token_hex(6), DATA / "tarefas"
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    with work_lock:
        for k in [k for k, w in work.items() if w["end"] and w["end"] < time.time() - 600]:
            del work[k]
        if any(not w["end"] and {vmid, new or vmid} & {w["vmid"], w["new"]} for w in work.values()):
            raise Refuse("working")
        w = work[wid] = {"id": wid, "vmid": vmid, "what": what, "new": new, "start": time.time(), "end": None, "error": None, **more}
    log = out / (wid + ".log")

    def go():
        try:
            r = subprocess.run(["systemd-run", "--quiet", "--collect", "--wait", "--unit=painel-pve-tarefa-" + wid, f"--description=Painel: {what} {vmid}", f"--property=StandardOutput=append:{log}",
                                f"--property=StandardError=append:{log}", sys.executable, "-I", "-c", RUNNER, json.dumps(steps), *([json.dumps(folders)] if folders else [])],
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace")
            if r.returncode:
                text = log.read_text(errors="replace")[-20000:] if log.exists() else r.stderr
                w["inside"] = "@inside" in text    # o disco já cresceu; falhou a parte de dentro da máquina
                w["folders"] = "@folders" in text  # as pastas do host não voltaram; a máquina ficou desligada
                w["error"] = pvesh_error(re.sub("@inside|@folders", "", text))
                print(f"tarefa {what} vmid={vmid}: {w['error']}", flush=True)
            log.unlink(missing_ok=True)
        except Exception as e:
            w["error"] = str(e) or type(e).__name__
        w["end"] = time.time()
        if what in ("backup", "restore", "job"):
            backups["when"] = 0
        poke.set()
    th = threading.Thread(target=go, daemon=True)
    th.start()
    th.join(3)   # um pedido recusado aparece logo
    if w["end"] and w["error"]:
        with work_lock:
            work.pop(wid, None)
        raise Refuse("diskinside" if w.get("inside") else "folders" if w.get("folders") else "proxmox", detail=w["error"])
    return {"id": wid}


SNAP_RE = re.compile(r"(?!(?:current|pending|vzdump)$)[A-Za-z][A-Za-z0-9_-]{1,39}")


def feature(g, name):
    return bool(pve("GET", f"/nodes/{NODE}/{g['type']}/{g['id']}/feature?feature={name}").get("hasFeature"))


def is_on(g):
    """Estado real: a lista do Proxmox leva alguns segundos para saber que a máquina desligou."""
    return pve("GET", f"/nodes/{NODE}/{g['type']}/{g['id']}/status/current")["status"] != "stopped"


def can_copy(g):
    return feature(g, "copy")


def known(vmid):
    with lock:
        g = next((g for g in state["guests"] if g["id"] == vmid), None)
    if not g:
        raise Refuse("noguest")
    return g


FOLDERS = DATA / "pastas"   # pastas do host tiradas de um container por um momento: <id>.json
SNAP_TYPES = {"lvmthin", "zfspool", "rbd", "btrfs"}


def host_folders(g):
    """Pastas do host que o container usa: {"mp0": "/tank/data,mp=/data"}. O Proxmox não faz snapshot com elas."""
    cur, new = read_conf(g["type"], g["id"]) if g["type"] == "lxc" else ({}, {})
    return {k: v for k, v in {**cur, **new}.items() if re.fullmatch(r"mp\d+", k) and v.startswith("/")}


def without_folders(g):
    """O que o `RUNNER` precisa para tirar e devolver as pastas; None se não há nenhuma."""
    if not host_folders(g) and not (FOLDERS / f"{g['id']}.json").exists():
        return None
    FOLDERS.mkdir(mode=0o700, parents=True, exist_ok=True)
    return {"path": f"/nodes/{NODE}/lxc/{g['id']}", "file": str(FOLDERS / f"{g['id']}.json")}


def can_snapshot(g):
    """O Proxmox responde "não" por causa das pastas; sem elas, o que decide é o storage de cada disco."""
    if not host_folders(g):
        return feature(g, "snapshot")
    kinds = {x["storage"]: x["type"] for x in pve("GET", f"/nodes/{NODE}/storage")}
    return all(kinds.get(v.split(":")[0]) in SNAP_TYPES for k, v in read_conf("lxc", g["id"])[0].items() if re.fullmatch(r"rootfs|mp\d+", k) and not v.startswith("/"))


def mend_folders():
    """Se o host caiu ou desligou no meio de um snapshot, devolve as pastas que ficaram de fora."""
    for f in FOLDERS.glob("*.json"):
        if not subprocess.run(["systemctl", "list-units", "--no-legend", "--plain", "painel-pve-tarefa-*"], capture_output=True, text=True).stdout.strip():
            try:
                print(f"devolvendo as pastas do host: vmid={f.stem}", flush=True)
                long_task(int(f.stem), "folders", [], folders={"path": f"/nodes/{NODE}/lxc/{int(f.stem)}", "file": str(f)})
            except (Refuse, ValueError) as e:
                print("pastas:", repr(e), file=sys.stderr, flush=True)


def read_snapshots(vmid):
    g = known(vmid)
    l = [x for x in pve("GET", f"/nodes/{NODE}/{g['type']}/{vmid}/snapshot") if x["name"] != "current"]
    return {"ok": can_snapshot(g), "folders": [v.split(",")[0] for v in host_folders(g).values()], "list": sorted(({"name": x["name"], "time": x.get("snaptime", 0), "text": x.get("description", "").strip(), "ram": bool(x.get("vmstate"))}
                                                         for x in l), key=lambda x: -x["time"])}


def snapshot(vmid, d):
    g, _ = editable(vmid)
    name, action, base = d.get("name"), d.get("action"), f"{g['type']}/{vmid}/snapshot"
    if not isinstance(name, str) or not SNAP_RE.fullmatch(name):
        raise Refuse("snapname")
    folders = without_folders(g) if action in ("create", "rollback") else None   # a volta usa a configuração do snapshot, que não tem as pastas
    if folders and (name in {x["name"] for x in pve("GET", f"/nodes/{NODE}/{base}")}) != (action == "rollback"):   # antes de desligar à toa
        raise Refuse("snapused" if action == "create" else "snapgone")
    if action == "create":
        text = d.get("text") or None
        if text is not None and (not isinstance(text, str) or len(text) > 2000 or "\0" in text):
            raise Refuse("invalid")
        s = step("create", base, snapname=name, description=text, vmstate=1 if d.get("ram") is True and g["type"] == "qemu" and g["status"] == "running" else None)
    elif action == "rollback":
        s = step("create", f"{base}/{name}/rollback", start=1 if not folders and is_on(g) else None)
    elif action == "delete":
        s = step("delete", f"{base}/{name}")
    else:
        raise Refuse("action")
    return long_task(vmid, {"create": "snapshot", "delete": "delsnapshot"}.get(action, action), [s], **({"folders": folders} if folders else {}))


# "read": hora da última leitura de cada storage; "bad": não respondeu; "off": desabilitado no Proxmox (ex.: servidor de backup que só liga à noite)
BACKUPS = DATA / "backups.json"
backups, backups_lock = {"list": [], "read": {}, "when": 0, "bad": [], "off": [], "names": None}, threading.Lock()


def stores(content):
    return [{"name": x["storage"], "free": x.get("avail", 0), "total": x.get("total", 0)}
            for x in pve("GET", f"/nodes/{NODE}/storage?" + urlencode({"content": content, "enabled": 1})) if x.get("active")]


def backup_stores():
    """Storages de backup deste servidor, inclusive os desabilitados, que a lista do nó esconde: {nome: habilitado}."""
    return {x["storage"]: not x.get("disable") for x in as_root("get", "/storage") or []
            if "backup" in x.get("content", "").split(",") and NODE in (x.get("nodes") or NODE).split(",")}


def read_backups(age=60):
    """Backups de todas as máquinas, inclusive as que não existem mais. Um storage fora do ar ou desabilitado mantém a
    última lista lida, que fica gravada: sem isso o painel diria "nenhum backup" sem ter olhado."""
    with backups_lock:
        if backups["names"] is None:
            try:
                old = json.loads(BACKUPS.read_text())
                backups.update(list=old["list"], read=old["read"])
            except (OSError, ValueError, KeyError):
                pass
        if time.time() - backups["when"] > age:
            new, bad, names, read = [], [], backup_stores(), dict(backups["read"])
            for n, on in names.items():
                try:
                    if not on:
                        raise Refuse("storageoff")
                    got = [{"vol": b["volid"], "vmid": int(b.get("vmid") or 0), "kind": b.get("subtype") or ("qemu" if "vma" in b.get("format", "") or b.get("format") == "pbs-vm" else "lxc"),
                            "storage": n, "time": b.get("ctime", 0), "size": b.get("size", 0), "text": b.get("notes", ""), "keep": bool(b.get("protected"))}
                           for b in as_root("get", f"/nodes/{NODE}/storage/{n}/content", content="backup") or []]
                    new, read[n] = new + got, time.time()
                except (Refuse, subprocess.TimeoutExpired):
                    if on:
                        bad.append(n)
                    new += [b for b in backups["list"] if b["storage"] == n]
            backups.update(list=sorted(new, key=lambda b: -b["time"]), bad=bad, off=[n for n, on in names.items() if not on],
                           read={n: t for n, t in read.items() if n in names}, names=list(names), when=time.time())
            write_private(BACKUPS, {"list": backups["list"], "read": backups["read"]})
        return backups["list"]


def backup_count(g):
    """[quantos, hora do último]; None antes da primeira leitura; "off" se não há nenhum conhecido e falta ler algum storage."""
    times = [b["time"] for b in backups["list"] if (b["vmid"], b["kind"]) == (g["id"], g["type"])]
    if times:
        return [len(times), max(times)]
    return None if backups["names"] is None else "off" if set(backups["names"]) - set(backups["read"]) else []


def poll_backups():
    time.sleep(5)
    while True:
        try:
            read_backups(600)
        except Exception as e:
            print("backups:", repr(e), file=sys.stderr, flush=True)
        time.sleep(30)


# ---------- aba Backup: os agendamentos do Proxmox, o caminho de cada um até onde os dados ficam, e os servidores de backup (PBS) ----------
JOB_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,59}")
STORE_ID = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,99}")
KEEPS = ("keep-last", "keep-hourly", "keep-daily", "keep-weekly", "keep-monthly", "keep-yearly")
ROOT_ONLY = ("script", "tmpdir", "dumpdir")   # o Proxmox só deixa o root@pam mexer nestes
MODES = {"mode": ("snapshot", "suspend", "stop"), "compress": ("0", "lzo", "gzip", "zstd", "1"), "notification-mode": ("auto", "legacy-sendmail", "notification-system", "none"),
         "mailnotification": ("always", "failure"), "pbs-change-detection-mode": ("legacy", "data", "metadata")}
NUMBERS = {"bwlimit": (0, 10**9), "zstd": (0, 256), "pigz": (0, 256), "ionice": (0, 8), "lockwait": (0, 10**5), "stopwait": (0, 10**5)}
FLAGS = ("enabled", "repeat-missed", "protected", "stdexcludes")
CHOICE = ("all", "vmid", "exclude", "pool")
# o que o painel edita; o resto que houver no agendamento fica como está
JOB_KEYS = {"node", "storage", "schedule", "comment", "mailto", "notes-template", "prune-backups", "performance", "fleecing", "exclude-path", *CHOICE, *ROOT_ONLY, *MODES, *NUMBERS, *FLAGS}


def props(d):
    return ",".join(f"{k}={v}" for k, v in d.items())


def as_props(v):
    """Um campo composto do Proxmox ("a=1,b=2") como dicionário; a API às vezes já o devolve aberto."""
    return {k: str(x) for k, x in v.items()} if isinstance(v, dict) else dict(x.split("=", 1) for x in str(v or "").split(",") if "=" in x)


def clean_job(d):
    """Os campos da janela de agendamento -> as opções do Proxmox. Ausente ou None = o padrão dele."""
    def bad(field):
        raise Refuse("jobfield", field=field)
    get = lambda k: None if d.get(k) in (None, "") else d[k]
    line = lambda k, top: v.strip() if isinstance(v := get(k), str) and len(v) <= top and not re.search(r"[\x00-\x1f]", v) else None if v is None else bad(k)
    ids = lambda k: ",".join(map(str, dict.fromkeys(v))) if isinstance(v := d.get(k), list) and 0 < len(v) <= 1000 and all(type(i) is int and 0 < i < EXT for i in v) else bad(k)
    out = {"schedule": line("schedule", 128) or bad("schedule"), "storage": line("storage", 100), "comment": line("comment", 512), "node": line("node", 63), "mailto": line("mailto", 512)}
    if out["storage"] and not STORE_ID.fullmatch(out["storage"]):
        bad("storage")
    if out["node"] and not re.fullmatch(r"[A-Za-z0-9-]+", out["node"]):
        bad("node")
    pick = d.get("pick")
    if pick == "vmid":
        out["vmid"] = ids("vmid")
    elif pick == "pool":
        out["pool"] = line("pool", 100) or bad("pool")
    elif pick in ("all", "exclude"):
        out["all"] = 1
        if pick == "exclude":
            out["exclude"] = ids("exclude")
    else:
        bad("pick")
    for k, l in MODES.items():
        v = get(k)
        out[k] = None if v is None else str(v) if str(v) in l else bad(k)
    for k, (a, b) in NUMBERS.items():
        v = get(k)
        out[k] = None if v is None else v if type(v) is int and a <= v <= b else bad(k)
    for k in FLAGS:
        v = d.get(k)
        out[k] = None if v is None else int(v) if type(v) is bool else bad(k)
    for k in ROOT_ONLY:
        out[k] = line(k, 512)
        if out[k] and not re.fullmatch(r"/[^,]*", out[k]):
            bad(k)
    note = get("notes-template")
    if note is not None and not (isinstance(note, str) and len(note) <= 1024 and not re.search(r"[\x00-\x09\x0b-\x1f]", note)):
        bad("notes-template")
    out["notes-template"] = note and note.replace("\\", "\\\\").replace("\n", "\\n")
    keep = get("prune-backups")
    if keep is not None:
        if not isinstance(keep, dict) or not keep or not (keep == {"keep-all": 1} or set(keep) <= set(KEEPS) and all(type(v) is int and 0 < v < 10**5 for v in keep.values())):
            bad("prune-backups")
        keep = props(keep)
    out["prune-backups"] = keep
    perf = get("performance")
    if perf is not None:
        if not isinstance(perf, dict) or not perf or not all(k in ("max-workers", "pbs-entries-max") and type(v) is int and 0 < v < 10**10 for k, v in perf.items()) or perf.get("max-workers", 1) > 256:
            bad("performance")
        perf = props(perf)
    out["performance"] = perf
    fl = get("fleecing")
    if fl is not None:
        if not isinstance(fl, dict) or type(fl.get("enabled")) is not bool or not (fl.get("storage") is None or isinstance(fl["storage"], str) and STORE_ID.fullmatch(fl["storage"])):
            bad("fleecing")
        fl = f"enabled={int(fl['enabled'])}" + (f",storage={fl['storage']}" if fl.get("storage") else "")
    out["fleecing"] = fl
    paths = d.get("exclude-path") or []
    if not (isinstance(paths, list) and len(paths) <= 100 and all(isinstance(x, str) and 0 < len(x.strip()) <= 512 and not re.search(r"[\x00-\x1f]", x) for x in paths)):
        bad("exclude-path")
    out["exclude-path"] = [x.strip() for x in paths] or None
    if not out["storage"] and not out["dumpdir"]:
        bad("storage")
    if not out["storage"] and (out["notes-template"] or out["protected"]):
        bad("notes-template" if out["notes-template"] else "protected")   # o Proxmox exige um storage para os dois
    return {k: v for k, v in out.items() if v is not None}


def show_job(j):
    """Um agendamento do Proxmox do jeito que a janela usa."""
    out = {k: v for k, v in j.items() if k in JOB_KEYS and k not in CHOICE}
    nums = lambda v: [int(x) for x in re.findall(r"\d+", str(v or ""))]
    whole = str(j.get("all", 0)) == "1"
    out.update(id=j["id"], next=j.get("next-run"), pick="pool" if j.get("pool") else "exclude" if whole and j.get("exclude") else "all" if whole else "vmid",
               vmid=nums(j.get("vmid")), exclude=nums(j.get("exclude")), pool=j.get("pool"), other=sorted(set(j) - JOB_KEYS - {"id", "type", "next-run", "digest"}))
    for k in FLAGS:
        out[k] = str(j[k]) == "1" if k in j else None
    out["enabled"] = out["enabled"] is not False
    for k in NUMBERS:
        if k in j:
            out[k] = int(j[k])
    if "compress" in j:
        out["compress"] = str(j["compress"])
    for k in ("prune-backups", "performance"):
        if j.get(k):
            out[k] = {a: int(b) for a, b in as_props(j[k]).items() if b.isdigit()}
    if j.get("fleecing"):
        v = j["fleecing"]
        f = as_props(v if isinstance(v, dict) else re.sub(r"^([01])(?=,|$)", r"enabled=\1", str(v)))
        out["fleecing"] = {"enabled": f.get("enabled") == "1", "storage": f.get("storage")}
    if j.get("notes-template"):
        out["notes-template"] = re.sub(r"\\(\\|n)", lambda m: "\n" if m[1] == "n" else "\\", j["notes-template"])
    if isinstance(j.get("exclude-path"), str):
        out["exclude-path"] = [x for x in re.split(r"[\0\n]", j["exclude-path"]) if x]
    return out


def raw_jobs():
    return {j["id"]: j for j in pve("GET", "/cluster/backup") if j.get("type", "vzdump") == "vzdump"}


def job_action(path, d, user):
    """Cria, muda, pausa, apaga ou inicia um agendamento de backup do Proxmox."""
    what = path.rsplit("/", 1)[1]
    require(user, "jobrun" if what == "iniciar" else "jobs")
    i, now_ = d.get("id"), raw_jobs()
    if what != "agendamento" or i:
        if not (isinstance(i, str) and JOB_ID.fullmatch(i)):
            raise Refuse("jobid")
    root = user == "root@pam"
    if what != "agendamento" and i not in now_:
        raise Refuse("nojob")
    if what == "apagar":
        as_root("delete", f"/cluster/backup/{i}")
    elif what == "pausar":
        if type(d.get("enabled")) is not bool:
            raise Refuse("invalid")
        as_root("set", f"/cluster/backup/{i}", enabled=int(d["enabled"]))
    elif what == "iniciar":
        return run_job(now_[i], root)
    else:
        new, new_one = clean_job(d), d.get("new") is True
        old = now_.get(i, {}) if not new_one else {}
        if new_one and i in now_:
            raise Refuse("jobexists", id=i)
        if not new_one and not old:
            raise Refuse("nojob")
        for k in ROOT_ONLY:
            if not root and (new.get(k) or "") != (old.get(k) or ""):
                raise Refuse("rootonly", field=k)
        gone = sorted(k for k in JOB_KEYS & set(old) if k not in new)
        if new_one:
            i = i or "backup-" + secrets.token_hex(4) + "-" + secrets.token_hex(2)
            as_root("create", "/cluster/backup", id=i, **new)
        else:
            as_root("set", f"/cluster/backup/{i}", **{k: v for k, v in new.items() if root or k not in ROOT_ONLY}, **({"delete": ",".join(gone)} if gone else {}))
    job_cache.pop(i, None)
    seen["jobs"] = 0
    return {"ok": True, "id": i}


def run_job(j, root):
    """Roda agora, com as mesmas opções do agendamento (o "Run now" do Proxmox)."""
    if not root and any(j.get(k) for k in ROOT_ONLY):
        raise Refuse("rootonly", field=next(k for k in ROOT_ONLY if j.get(k)))
    if j.get("storage") and next((x for x in storage_list() if x["storage"] == j["storage"]), {}).get("disable"):
        raise Refuse("storageoff", name=j["storage"])
    opts = {k: props(v) if isinstance(v, dict) else v for k, v in j.items() if k not in ("id", "type", "node", "schedule", "next-run", "comment", "repeat-missed", "enabled", "digest", "starttime", "dow", "all", "quiet")}
    if str(j.get("all", 0)) == "1":
        opts["all"] = 1
    nodes = [j["node"]] if j.get("node") else [n["node"] for n in pve("GET", "/nodes") if n.get("status") == "online"]
    steps = []
    for n in nodes:
        s = step("create", "vzdump", **opts)
        s[2] = f"/nodes/{n}/vzdump"
        steps.append(s)
    if any(w["what"] == "job" and not w["end"] for w in work.values()):
        raise Refuse("jobworking")
    return long_task(None, "job", steps, job=j["id"])


def find_run(wid):
    """A tarefa do Proxmox que um pedido feito aqui abriu. Ela aparece instantes depois do clique; None enquanto isso."""
    w = work.get(wid)
    if not w or w["what"] not in ("backup", "job"):
        raise Refuse("notask")
    if not w.get("upid"):
        l = [t for t in pve("GET", f"/nodes/{NODE}/tasks?" + urlencode({"source": "all", "typefilter": "vzdump", "limit": 20}))
             if t["starttime"] >= int(w["start"]) - 1 and str(t.get("id") or "") == str(w["vmid"] or t.get("id") or "")]
        w["upid"] = min(l, key=lambda t: t["starttime"])["upid"] if l else None
    if not w["upid"] and w["error"]:
        raise Refuse("proxmox", detail=w["error"][:400])
    return w["upid"]


# Andamento: o que o log do vzdump diz. Numa VM ele traz a porcentagem; num CT enviado a um PBS só diz, a cada minuto,
# quanto já processou, e a porcentagem é uma estimativa pelo tamanho do último backup dele (ou pelo disco usado, se não há nenhum).
RUN_RE = re.compile(r"UPID:([A-Za-z0-9-]+):[0-9A-F]+:[0-9A-F]+:([0-9A-F]+):vzdump:[^:/\s]*:[^:/\s]+:")
RUN_UNITS = {"B": 1, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40}
run_logs = {}   # upid -> linhas já lidas


def run_lines(upid):
    m = RUN_RE.fullmatch(upid or "")
    if not m:
        raise Refuse("notask")
    base = f"/nodes/{m[1]}/tasks/{quote(upid, safe='')}"
    try:
        st, l = pve("GET", base + "/status"), run_logs.setdefault(upid, [])
        while len(l) < 50000:
            got = pve("GET", f"{base}/log?" + urlencode({"start": len(l), "limit": 1000}))
            got = [x["t"] for x in got if x["n"] > len(l)]
            l += got
            if len(got) < 1000:
                break
    except PveError:
        raise Refuse("notask")
    for k in [k for k in run_logs if k != upid][:-8]:
        run_logs.pop(k, None)
    return st, l


def job_header(line):
    """Primeira linha do log -> o que foi pedido: (máquinas, storage, todas?, menos, pool)"""
    if not line.startswith("INFO: starting new backup job: vzdump"):
        return None
    try:
        w = shlex.split(line.split(": vzdump", 1)[1])
    except ValueError:
        return None
    o, ids, k = {}, [], None
    for x in w:
        if x.startswith("--"):
            k, _, v = x[2:].partition("=")
            o[k] = v
            if v:
                k = None
        elif k:
            o[k], k = x, None
        elif x.isdigit():
            ids.append(int(x))
    return tuple(sorted(ids)), o.get("storage"), o.get("all") == "1", tuple(sorted(int(x) for x in re.findall(r"\d+", o.get("exclude", "")))), o.get("pool")


def job_key(j):
    s = show_job(j)
    return tuple(sorted(s["vmid"])), j.get("storage"), s["pick"] in ("all", "exclude"), tuple(sorted(s["exclude"])), s["pool"]


def progress(lines, status=None, expect=(), sizes={}):
    """O log de um backup -> {"pct","est","guests":[{"id","state","pct","est","error"}]}. `status`: resultado final da tarefa."""
    guests, cur = {i: {"id": i, "state": "wait", "pct": 0, "est": False, "error": None} for i in expect}, None
    head = next((h for h in map(job_header, lines[:3]) if h), None)
    for i in head[0] if head else ():
        guests.setdefault(i, {"id": i, "state": "wait", "pct": 0, "est": False, "error": None})
    for l in lines:
        if m := re.match(r"INFO: Starting Backup of VM (\d+) \((\w+)\)", l):
            cur = guests.setdefault(int(m[1]), {"id": int(m[1]), "pct": 0, "est": False, "error": None})
            cur.update(state="run", kind=m[2])
        elif m := re.match(r"INFO: Finished Backup of VM (\d+) \(([\d:]+)\)", l):
            if int(m[1]) in guests:
                guests[int(m[1])].update(state="ok", pct=100, est=False, took=m[2])
            cur = None
        elif m := re.match(r"ERROR: Backup of VM (\d+) failed - (.*)", l):
            guests.setdefault(int(m[1]), {"id": int(m[1]), "pct": 0, "est": False}).update(state="failed", error=m[2][:400])
            cur = None
        elif cur and (m := re.match(r"INFO:\s+(\d+)% \(", l)):
            cur["pct"] = min(99, int(m[1]))
        elif cur and (m := re.match(r"INFO: processed ([\d.]+) ([KMGT]?i?B) in ", l)) and sizes.get(cur["id"]) and m[2] in RUN_UNITS:
            cur.update(pct=max(cur["pct"], min(95, round(100 * float(m[1]) * RUN_UNITS[m[2]] / sizes[cur["id"]]))), est=True)
    l = list(guests.values())
    if status is not None:
        for g in l:
            if g["state"] in ("wait", "run"):
                g["state"] = "skipped" if g["state"] == "wait" else "failed"
    good = status is not None and (status == "OK" or status.startswith("WARNINGS"))
    over = ("ok", "failed") if status is None else ("ok",)     # depois de uma falha vale só o que ficou pronto
    done = sum(100 if g["state"] in over else g["pct"] for g in l)
    return {"pct": 100 if good else min(99, done // len(l)) if l else 0, "est": any(g["est"] and g["state"] == "run" for g in l), "guests": l}


def run_progress(upid, start):
    st, l = run_lines(upid)
    head = next((h for h in map(job_header, l[:3]) if h), None)
    j = next((j for j in seen["raw"].values() if head and job_key(j) == head), None)
    sizes = {}
    for b in backups["list"]:     # do mais novo para o mais velho
        sizes.setdefault(b["vmid"], b["size"])
    for g in state["guests"]:     # nunca teve backup: vale o espaço que ela ocupa
        sizes.setdefault(g["id"], g.get("disk"))
    end = st.get("status") != "running"
    out = progress(l, st.get("exitstatus") or "?" if end else None, [g["id"] for g in job_guests(j)] if j and head and head[2:] != (False, (), None) else (), sizes)
    names = {g["id"]: g["name"] for g in state["guests"]}
    for g in out["guests"]:
        g["name"] = names.get(g["id"])
    return {**out, "upid": upid, "running": not end, "status": st.get("exitstatus") if end else None, "start": st.get("starttime"), "user": st.get("user"),
            "job": j and j["id"], "storage": head and head[1], "lines": l[start:start + 5000], "from": start, "total": len(l)}


def active_runs():
    return [{"upid": t["upid"], "start": t["starttime"], "user": t.get("user")} for t in pve("GET", f"/nodes/{NODE}/tasks?" + urlencode({"source": "active", "typefilter": "vzdump"})) if t.get("status") in (None, "", "RUNNING", "running")]


def running_now():
    out = []
    for r in active_runs():
        try:
            x = run_progress(r["upid"], 10**9)
            out.append({**r, **{k: x[k] for k in ("pct", "est", "job")}, "guest": next((g["id"] for g in x["guests"] if g["state"] == "run"), None)})
        except (Refuse, PveError, OSError):
            out.append({**r, "pct": 0, "est": False, "job": None, "guest": None})
    return out


def stop_run(upid):
    m = RUN_RE.fullmatch(upid or "")
    if not m:
        raise Refuse("notask")
    as_root("delete", f"/nodes/{m[1]}/tasks/{upid}")
    return {"ok": True}


# "raw": agendamentos como o Proxmox os dá; "runs": upid -> o que rodou; "pbs": storage de PBS -> última leitura do servidor
PBS_FILE = DATA / "servidores-backup.json"
seen, seen_lock = {"jobs": 0, "raw": {}, "runs": {}, "early": []}, threading.Lock()
job_cache = {}      # agendamento -> (configuração, hora, máquinas incluídas)
pbs, pbs_at = {}, {}    # máquina -> última leitura do PBS dela; "endereço:porta" de um storage -> máquina que atende ali
try:
    d = json.loads(PBS_FILE.read_text())
    pbs, pbs_at = {int(k): v for k, v in d["read"].items()}, d["at"]
except (OSError, ValueError, KeyError, AttributeError):
    pass
certs = {}      # (endereço, porta) -> (hora, certificado que respondeu)


def job_guests(j):
    """As máquinas que o Proxmox diz que entram neste agendamento."""
    conf, old = json.dumps({k: v for k, v in j.items() if k != "next-run"}, sort_keys=True), job_cache.get(j["id"])
    if not old or old[0] != conf or time.time() - old[1] > 600:
        try:
            tree = pve("GET", f"/cluster/backup/{j['id']}/included_volumes")
            old = job_cache[j["id"]] = (conf, time.time(), [{"id": int(g["id"]), "name": g.get("name"), "type": g.get("type")} for g in tree.get("children", []) if str(g.get("id", "")).isdigit()])
        except (PveError, OSError):
            return old[2] if old else []
    return old[2]


def read_runs():
    """Resultado dos últimos backups agendados: a tarefa não diz de que agendamento é, mas o log começa com o que foi pedido."""
    runs, early = {}, []
    for t in pve("GET", f"/nodes/{NODE}/tasks?" + urlencode({"typefilter": "vzdump", "limit": 100})):
        if not t.get("endtime"):
            continue
        old = seen["runs"].get(t["upid"])
        if not old:
            try:
                first = pve("GET", f"/nodes/{NODE}/tasks/{quote(t['upid'], safe='')}/log?" + urlencode({"start": 0, "limit": 3}))
            except (PveError, OSError):
                continue
            old = {"upid": t["upid"], "start": t["starttime"], "end": t["endtime"], "status": t.get("status", "?"), "key": next((h for h in (job_header(x["t"]) for x in first) if h), None)}
        runs[t["upid"]] = old
        if not old["key"] and old["status"] != "OK" and t.get("user") == "root@pam" and time.time() - old["start"] < 7 * 86400:
            early.append({k: old[k] for k in ("upid", "start", "status")})
    seen.update(runs=runs, early=early)


PBS_PROBE = r"""PATH=$PATH:/usr/sbin:/sbin; export PATH
command -v proxmox-backup-debug >/dev/null || { echo NOPBS; exit 0; }
for p in version config/datastore config/s3 config/remote admin/sync admin/verify admin/prune admin/gc status/datastore-usage nodes/localhost/tasks; do
  case $p in admin/sync) o="--sync-direction all";; nodes/localhost/tasks) o="--errors 1 --limit 20";; *) o=;; esac
  echo "@ $p"; proxmox-backup-debug api get "/$p" $o --output-format json 2>/dev/null | tr -d '\n'; echo
done
[ -s /etc/proxmox-backup/proxy.pem ] && { echo "@ cert"; openssl x509 -in /etc/proxmox-backup/proxy.pem -outform DER 2>/dev/null | sha256sum | sed 's/ .*/"/; s/^/"/'; }
echo "@ end"
"""
PBS_UNIT, PBS_PORT = "proxmox-backup-proxy", 8007


def parse_pbs(text):
    """Só os campos que a página mostra: as chaves e senhas dos S3 e dos remotos não são guardadas nem enviadas."""
    got = {}
    for part in text.split("@ ")[1:]:
        k, _, v = part.partition("\n")
        try:
            got[k.strip()] = json.loads(v)
        except ValueError:
            pass
    if "end" not in text.rsplit("@ ", 1)[-1] or "config/datastore" not in got:
        raise Refuse("inner", detail="Proxmox Backup Server")
    keep = lambda l, *names: [{k: x[k] for k in names if x.get(k) is not None} for x in got.get(l) or []]
    use, gc = {x["store"]: x for x in got.get("status/datastore-usage") or []}, {x["store"]: x for x in got.get("admin/gc") or []}
    out = []
    for x in keep("config/datastore", "name", "path", "comment", "backend", "maintenance-mode", "gc-schedule", "backing-device"):
        b, u, g = as_props(x.pop("backend", "")), use.get(x["name"], {}), gc.get(x["name"], {})
        out.append({**x, "s3": b.get("client") if b.get("type") == "s3" else None, "bucket": b.get("bucket"), "used": u.get("used"), "total": u.get("total"), "full": u.get("estimated-full-date"), "error": u.get("error"),
                    "gc": {"end": g.get("last-run-endtime"), "status": g.get("last-run-state"), "next": g.get("next-run"), "disk": g.get("disk-bytes"), "data": g.get("index-data-bytes")}})
    v = got.get("version") or {}
    run_ = ("last-run-endtime", "last-run-state", "next-run", "schedule", "comment", "disable")
    cert = got.get("cert")
    return {"cert": cert if isinstance(cert, str) and re.fullmatch(r"[0-9a-f]{64}", cert) else None, "version": f"{v.get('version', '')}.{v.get('release', '')}".strip("."), "stores": out,
            "s3": keep("config/s3", "id", "endpoint", "port", "region"), "remotes": keep("config/remote", "name", "host", "port", "comment"),
            "sync": keep("admin/sync", "id", "store", "ns", "remote", "remote-store", "remote-ns", "sync-direction", *run_), "verify": keep("admin/verify", "id", "store", "ns", *run_),
            "prune": keep("admin/prune", "id", "store", "ns", *KEEPS, *run_),
            "failed": [x for x in keep("nodes/localhost/tasks", "worker_type", "worker_id", "starttime", "status") if x.get("worker_type") != "reader"][:5]}


def addresses(name):
    try:
        return {x[4][0] for x in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)}
    except OSError:
        return {name}


def pbs_address(x):
    """O endereço de um storage do tipo PBS, com a porta."""
    return f"{x['server']}:{x.get('port') or PBS_PORT}"


def served_cert(host, port):
    """O certificado de quem atende neste endereço. É só para reconhecer a máquina: nada é enviado."""
    old = certs.get((host, port))
    if not old or not old[1] or time.time() - old[0] > 600:
        try:
            old = time.time(), hashlib.sha256(ssl.PEM_cert_to_DER_cert(ssl.get_server_certificate((host, port), timeout=3))).hexdigest()
        except (OSError, ValueError):
            old = time.time(), None
        certs[host, port] = old
    return old[1]


def machine_at(host):
    """A VM, o CT ou a máquina remota que tem este endereço. None se nenhuma tem."""
    ips = addresses(host)
    if ips & {"127.0.0.1", "::1"} or host == HOST:
        return 0
    try:   # quem respondeu por este IP na rede (/proc/net/arp: IP, tipo, situação, MAC, ...)
        macs = {f[3].lower() for f in map(str.split, Path("/proc/net/arp").read_text().splitlines()[1:]) if f[0] in ips and f[3] != "00:00:00:00:00:00"}
    except (OSError, IndexError):
        macs = set()
    for g in state["guests"]:
        nets = [v.lower() for k, v in read_conf(g["type"], g["id"])[0].items() if re.fullmatch(r"net\d+", k)]
        if g.get("ip") in ips or any(m in v for m in macs for v in nets) or any(f"ip={i}/" in v for i in ips for v in nets):
            return g["id"]
    return next((i for i, s in list(servers.items()) if s["host"] == host or addresses(s["host"]) & ips), None)


def still_here(i):
    return i == 0 or i in servers or i in {g["id"] for g in state["guests"]}


def find_pbs(host, port, stores):
    """A máquina onde roda o PBS deste endereço. O certificado decide, porque um endereço pode levar a servidores diferentes conforme a porta."""
    cert, old = served_cert(host, port), pbs_at.get(f"{host}:{port}")
    if cert:
        i = next((i for i, x in pbs.items() if x.get("cert") == cert), None)
        if i is not None:
            return i
    elif old is not None and still_here(old):   # desligado, ninguém responde: vale a máquina de antes
        return old
    i = machine_at(host)
    has = {d["name"] for d in pbs.get(i, {}).get("stores", [])}
    if has and not stores & has:
        return None     # quem atende nesta porta é outro servidor
    return i


def installed_pbs():
    """As máquinas ligadas que têm o PBS instalado, sendo ou não um storage do Proxmox."""
    out = {i for i, u in list(units_now.items()) if PBS_UNIT in u}
    return out | {0} if Path(f"/lib/systemd/system/{PBS_UNIT}.service").exists() else out


def read_pbs(i):
    try:
        r = subprocess.run(["sh", "-c", PBS_PROBE], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=60) if i == 0 else run(i, "sh", "-c", PBS_PROBE, timeout=60)
        if "NOPBS" in r.stdout:
            raise Refuse("nopbs")
        if r.returncode:
            raise Refuse("inner", detail=(r.stderr.strip() or "?")[:160])
        new = {**parse_pbs(r.stdout), "read": time.time(), "error": None}
    except subprocess.TimeoutExpired:
        new = {**pbs.get(i, {}), "error": {"error": "innertimeout"}}
    except (Refuse, OSError) as e:
        new = {**pbs.get(i, {}), "error": e.out if isinstance(e, Refuse) else {"error": "inner", "detail": str(e)[:160]}}
    pbs[i] = {**new, "tried": time.time()}


def storage_list():
    return pve("GET", "/storage") or []


def read_storages():
    """Os storages que guardam backup, com o destino de cada um."""
    live = {x["storage"]: x for x in pve("GET", f"/nodes/{NODE}/storage?" + urlencode({"content": "backup"}))}
    out = []
    for x in storage_list():
        if "backup" not in x.get("content", "").split(","):
            continue
        n = live.get(x["storage"], {})
        out.append({**{k: x[k] for k in ("storage", "type", "server", "port", "datastore", "namespace", "path", "export", "share", "nodes", "pool", "monhost", "subdir") if x.get(k)}, "off": bool(x.get("disable")),
                    "keep": as_props(x.get("prune-backups")), "active": bool(n.get("active")), "used": n.get("used"), "total": n.get("total"), "encrypted": bool(x.get("encryption-key"))})
    return sorted(out, key=lambda x: x["storage"])


def look_pbs(was):
    """Uma volta da leitura dos PBS. Devolve se algo mudou."""
    want = {}
    for x in storage_list():
        if x.get("type") == "pbs" and x.get("server"):
            want.setdefault(pbs_address(x), (x["server"], int(x.get("port") or PBS_PORT), set()))[2].add(x.get("datastore"))
    up = {g["id"]: g["status"] == "running" and not g.get("paused") for g in state["guests"]}
    on = lambda i: i == 0 or i >= EXT or bool(up.get(i))
    before, here = (dict(pbs_at), set(pbs)), installed_pbs()
    at = {k: find_pbs(*v) for k, v in want.items()}
    pbs_at.clear()
    pbs_at.update(at)
    used = {i for i in at.values() if i is not None}
    for i in [i for i in pbs if i not in used and (not still_here(i) or i not in here and on(i) and units_now.get(i))]:
        del pbs[i]      # a máquina ou o PBS dela não existe mais
    changed = before != (dict(pbs_at), set(pbs))
    for i in used | {i for i in here if still_here(i)} | set(pbs):
        old = pbs.get(i, {})
        if not on(i):
            changed |= bool(old.get("error"))
            pbs[i] = {**old, "error": None}
        elif not was.get(i) or time.time() - old.get("tried", 0) > 600 or old.get("error") and time.time() - old.get("tried", 0) > 60:
            read_pbs(i)
            changed = True
        was[i] = on(i)
    return changed


def poll_pbs():
    """Cada PBS é lido a cada 10 min enquanto estiver ligado. Um que só acorda para os backups fica com a última leitura, que é gravada."""
    time.sleep(8)
    was = {}
    while True:
        try:
            if look_pbs(was):
                write_private(PBS_FILE, {"read": pbs, "at": pbs_at})
        except Exception as e:
            print("servidores de backup:", repr(e), file=sys.stderr, flush=True)
        time.sleep(30)


def backup_page(user):
    """Tudo o que a aba Backup mostra."""
    with seen_lock:
        if time.time() - seen["jobs"] > 8:
            seen["raw"] = raw_jobs()
            read_runs()
            seen["stores"] = read_storages()
            seen["jobs"] = time.time()
    last = {}
    for b in backups["list"]:
        last.setdefault((b["storage"], b["vmid"]), b["time"])
    runs, jobs_, covered = sorted(seen["runs"].values(), key=lambda r: -r["start"]), [], set()
    for j in seen["raw"].values():
        got, r = job_guests(j), next((r for r in runs if r["key"] and tuple(r["key"]) == job_key(j)), None)
        s = show_job(j)
        if s["enabled"]:
            covered |= {g["id"] for g in got}
        jobs_.append({**s, "guests": [{**g, "last": last.get((j.get("storage"), g["id"]))} for g in got], "run": r and {k: r[k] for k in ("upid", "start", "end", "status")}})
    status = {g["id"]: (g["name"], g["status"], g.get("paused"), g.get("lock")) for g in state["guests"]}
    shown = lambda a: a.removesuffix(f":{PBS_PORT}")
    stores_, at = [{**x, "srv": pbs_address(x)} if x["type"] == "pbs" and x.get("server") else x for x in seen["stores"]], dict(pbs_at)
    used, hosts = sorted({x["srv"] for x in stores_ if x.get("srv")}), []
    for i, x in sorted(pbs.items()):
        g = status.get(i) or ((servers[i]["name"], server_info.get(i, {}).get("status"), None, None) if i in servers else (None, None, None, None))
        mine = [a for a in used if at.get(a) == i]
        hosts.append({"at": mine, "hosts": [shown(a) for a in mine], "vmid": i, "name": g[0] or (NODE if i == 0 else None), "on": i == 0 or g[1] == "running" and not g[2],
                      **{k: v for k, v in x.items() if k not in ("tried", "cert", "vmid")}})
    hosts += [{"at": [a], "hosts": [shown(a)], "vmid": None, "name": None, "on": False} for a in used if at.get(a) not in pbs]
    return {"jobs": sorted(jobs_, key=lambda j: (not j["enabled"], j["next"] or 9e12, j["id"])), "storages": stores_, "servers": hosts, "active": running_now(), "early": seen["early"],
            "uncovered": [{"id": g["id"], "name": g["name"], "type": g["type"]} for g in state["guests"] if g["id"] not in covered], "read": backups["read"], "root": user == "root@pam", "node": NODE,
            "now": time.time()}


def job_choices():
    """O que a janela de agendamento oferece."""
    return {"nodes": sorted(n["node"] for n in pve("GET", "/nodes")), "pools": sorted(x["poolid"] for x in pve("GET", "/pools") or []),
            "fleecing": sorted(x["storage"] for x in storage_list() if {"images", "rootdir"} & set(x.get("content", "").split(",")) and not x.get("disable"))}


def next_dates(text):
    if not (isinstance(text, str) and 0 < len(text) <= 128):
        raise Refuse("jobfield", field="schedule")
    try:
        return [x["timestamp"] for x in pve("GET", "/cluster/jobs/schedule-analyze?" + urlencode({"schedule": text, "iterations": 5}))]
    except PveError:
        raise Refuse("jobfield", field="schedule")


def backup(vmid, d):
    editable(vmid)
    if d.get("storage") not in {s["name"] for s in stores("backup")}:
        raise Refuse("storage")
    # remove=0: um backup avulso não apaga os antigos
    return long_task(vmid, "backup", [step("create", "vzdump", vmid=vmid, storage=d["storage"], mode="snapshot", remove=0, compress="zstd", **{"notes-template": "{{guestname}}"})])


def taken():
    return {int(Path(f).stem) for f in glob.glob("/etc/pve/nodes/*/lxc/*.conf") + glob.glob("/etc/pve/nodes/*/qemu-server/*.conf") if Path(f).stem.isdigit()}


def new_id():
    """Primeiro número livre que também não tem backups: misturar os de duas máquinas faria a limpeza apagar os errados."""
    used = taken() | {b["vmid"] for b in read_backups()}
    unread = set(backups["names"] or []) - set(backups["read"])     # não sei que números têm backup: fico acima de todos
    return next(i for i in range(max(used | {99}) + 1 if unread else 100, 10**6) if i not in used)


def backup_conf(vol):
    return parse_conf(as_root("get", f"/nodes/{NODE}/vzdump/extractconfig", volume=vol) or "")[0]


def find_backup(g, vol):
    b = next((b for b in read_backups() if b["vol"] == vol and b["vmid"] == g["id"] and b["kind"] == g["type"]), None)
    if not b:
        raise Refuse("nobackup")
    if b["storage"] in backups["off"]:
        raise Refuse("storageoff", name=b["storage"])
    return b


def nets_of(conf):
    return [net_card(k, conf[k]) for k in sorted(conf) if re.fullmatch(r"net\d+", k)]


def disks_of(kind, conf):
    return [disk_card(k, v) for k, v in sorted(conf.items()) if re.fullmatch(r"rootfs|mp\d+" if kind == "lxc" else r"(?:ide|sata|scsi|virtio|efidisk|tpmstate)\d+", k) and "media=cdrom" not in v]


def not_in_backup(conf):
    """Discos de um CT que o backup não leva: restaurar por cima os recriaria vazios."""
    return [d["at"] for d in disks_of("lxc", conf) if d["id"] != "rootfs" and "storage" in d and dict(options(conf[d["id"]])).get("backup") != "1"]


def copy_form(vmid, vol=None):
    """O que a janela de clonar (ou de restaurar o backup `vol`) precisa saber."""
    g = known(vmid)
    if vol:
        find_backup(g, vol)
    now = merged(*read_conf(g["type"], vmid))
    conf = backup_conf(vol) if vol else now
    disks = disks_of(g["type"], conf)
    name = conf.get("hostname" if g["type"] == "lxc" else "name") or g["name"]
    return {"id": new_id(), "name": (name.split(".")[0][:55] + "-copy"), "stores": stores("rootdir" if g["type"] == "lxc" else "images"), "size": sum(d["size"] for d in disks if "path" not in d),
            "from": next((d["storage"] for d in disks_of(g["type"], now) if "storage" in d), None), "nets": [{k: n[k] for k in ("id", "name", "ip", "gw")} for n in nets_of(conf)],
            "folders": [d["path"] for d in disks if "path" in d], "pci": any(re.fullmatch(r"hostpci\d+", k) for k in conf),
            "lost": not_in_backup(now) if vol and g["type"] == "lxc" else [], "copy": bool(vol) or can_copy(g)}


NAME2_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def copy_target(kind, d, conf):
    """Confere os dados da máquina nova e devolve (número, nome, storage, passo que a deixa separada da original)."""
    i, name = d.get("newid"), d.get("name")
    if type(i) is not int or not 100 <= i <= 999999999:
        raise Refuse("newid")
    if i in taken():
        raise Refuse("idused", id=i)
    if any(b["vmid"] == i for b in read_backups()):
        raise Refuse("idbackups", id=i)
    if not isinstance(name, str) or not NAME2_RE.fullmatch(name):
        raise Refuse("newname")
    if d.get("storage") not in {s["name"] for s in stores("rootdir" if kind == "lxc" else "images")}:
        raise Refuse("storage")
    opts, ips = {"onboot": 0, "hostname" if kind == "lxc" else "name": name}, d.get("ips") if isinstance(d.get("ips"), dict) else {}
    tags = [x for x in re.split(r"[;, ]+", conf.get("tags", "")) if x and not tag_ip(x)]
    for n in nets_of(conf):
        o = options(n["raw"])
        if kind == "qemu":
            if d.get("unplug") is not False:   # o IP fica dentro do sistema dela, igual ao da original
                opts[n["id"]] = ",".join([o[0][0] or o[0][1], *(f"{k}={v}" for k, v in o[1:] if k != "link_down"), "link_down=1"])
        else:
            new = {}
            if "/" in (n["ip"] or ""):
                a = ips.get(n["id"]) if isinstance(ips.get(n["id"]), dict) else {}
                ip, gw = a.get("ip"), a.get("gw") or None
                check_ip(i, ip, gw, {})
                if ip in ("dhcp", "manual"):
                    raise Refuse("ip")
                new = {"ip": ip, "gw": gw}
                if IP_TAG_PREFIX and ip.startswith(IP_TAG_PREFIX):
                    tags.insert(0, ip.split("/")[0][len(IP_TAG_PREFIX):])
            opts[n["id"]] = ",".join(f"{k}={v}" for k, v in {**dict(o), **new}.items() if v and k not in ("hwaddr", "ip6", "gw6"))
    drop = [k for k in ("startup",) if k in conf]
    if kind == "lxc":
        drop += [x["id"] for x in disks_of("lxc", conf) if "path" in x]   # pasta do host: as duas gravariam no mesmo lugar
    if tags:
        opts["tags"] = ";".join(tags)
    elif "tags" in conf:
        drop.append("tags")
    if drop:
        opts["delete"] = ",".join(sorted(drop))
    return i, name, d["storage"], step("set", f"{kind}/{i}/config", **opts)


def clone(vmid, d):
    g, _ = editable(vmid)
    if not can_copy(g):
        raise Refuse("nocopy")
    if g["type"] == "lxc" and is_on(g):
        raise Refuse("stopfirst")
    i, name, store, after = copy_target(g["type"], d, merged(*read_conf(g["type"], vmid)))
    s = step("create", f"{g['type']}/{vmid}/clone", newid=i, **{"hostname" if g["type"] == "lxc" else "name": name}, full=1, storage=store)
    return long_task(vmid, "clone", [s, after], i)


def restore(vmid, d):
    g = known(vmid)
    b, over, ct = find_backup(g, d.get("vol")), d.get("over"), g["type"] == "lxc"
    if over is True:
        editable(vmid)
        if is_on(g):
            raise Refuse("stopfirst")
        if type(d.get("confirm")) is not int or d["confirm"] != vmid:
            raise Refuse("confirm")
        lost = not_in_backup(merged(*read_conf("lxc", vmid))) if ct else []
        if lost:
            raise Refuse("notinbackup", disks=", ".join(lost))
        store = d.get("storage")
        if store not in {s["name"] for s in stores("rootdir" if ct else "images")} and (ct or store):
            raise Refuse("storage")
        i, more, after = vmid, {"force": 1}, []
    elif over is False:
        i, name, store, after = copy_target(g["type"], d, backup_conf(b["vol"]))
        more, after = {"unique": 1}, [after]
    else:
        raise Refuse("confirm")
    s = step("create", "lxc", vmid=i, ostemplate=b["vol"], restore=1, storage=store, **more) if ct else step("create", "qemu", vmid=i, archive=b["vol"], storage=store or None, **more)
    return long_task(vmid, "restore", [s, *after], None if over else i)


# Discos: aumentar, com o espaço novo dividido entre os volumes de dentro da máquina, e mudar de storage.
# Num CT cada disco é um volume só e o próprio Proxmox aumenta o sistema de arquivos. Numa VM ele só aumenta o disco: o
# resto é feito dentro dela, pelo guest agent, e só em Linux.
LOOK = r"""
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
echo '@lsblk'; lsblk -J -b -l -o NAME,KNAME,TYPE,SIZE,FSTYPE,MOUNTPOINT,UUID,PTTYPE,PARTTYPE,PKNAME
echo '@sys'; for d in /sys/class/block/*; do echo "${d##*/} $(cat $d/start 2>/dev/null || echo 0) $(cat $d/size) $(cat $d/partition 2>/dev/null || echo 0)"; done
echo '@id'; for l in /dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-*; do case $l in *-part*) ;; *) echo "${l##*drive-} $(readlink -f "$l")";; esac; done
echo '@df'; df -P -B1
echo '@lvs'; lvs --reportformat json -o lv_name,vg_name,lv_attr,lv_dm_path
echo '@vgs'; vgs --reportformat json --units b --nosuffix -o vg_name,vg_free_count,vg_extent_size
echo '@pvs'; pvs --reportformat json --units b --nosuffix -o pv_name,vg_name,pv_size,dev_size
echo '@tools'; for x in sfdisk partx pvresize lvextend resize2fs xfs_growfs btrfs; do command -v $x; done
exit 0
"""
# argumentos: disco, tamanho que ele deve ter, partição estendida, partição, volume físico do LVM e, para cada volume: dispositivo, sistema de arquivos, pasta, grupo, extents
GROW = r"""
set -e
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
d=$1 want=$2 ext=$3 part=$4 pv=$5; shift 5
s=/sys/class/block/$d i=0
while [ $(($(cat $s/size) * 512)) -lt "$want" ]; do
  if [ $i -ge 20 ]; then echo "the system still sees the old disk size" >&2; exit 1; fi
  if [ -e $s/device/rescan ]; then echo 1 > $s/device/rescan; fi
  sleep 1; i=$((i + 1))
done
for p in $ext $part; do
  echo ', +' | sfdisk -q --no-reread --no-tell-kernel --wipe never --wipe-partitions never -N "$p" "/dev/$d"
  partx -u "/dev/$d"
done
if [ -n "$pv" ]; then pvresize -q "/dev/$pv"; fi
while [ $# -gt 0 ]; do
  dev=$1 fs=$2 at=$3 vg=$4 n=$5; shift 5
  if [ -n "$vg" ]; then
    free=$(vgs --noheadings -o vg_free_count "$vg" | tr -d ' ')
    if [ "$n" -gt "$free" ] && [ $((n - free)) -le 2 ]; then n=$free; fi
    if [ "$n" -gt 0 ]; then lvextend -q -l "+$n" "$dev"; fi
  fi
  case $fs in
    ext*) resize2fs "$dev";;
    xfs) xfs_growfs "$at";;
    btrfs) btrfs filesystem resize max "$at";;
  esac
done
"""
INSIDE = r"""
import json, subprocess, sys
r = subprocess.run(["qm", "guest", "exec", sys.argv[1], "--timeout", "900", "--", *sys.argv[2:]], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace")
try:
    d = json.loads(r.stdout)
except ValueError:
    sys.exit("@inside\n" + (r.stderr or r.stdout or "no answer"))
if d.get("exitcode") != 0:
    sys.exit("@inside\n" + (d.get("err-data") or d.get("out-data") or "no answer"))
"""
TOOLS = {"ext2": "resize2fs", "ext3": "resize2fs", "ext4": "resize2fs", "xfs": "xfs_growfs", "btrfs": "btrfs"}


def inside_disk(text, disk, size, others=()):
    """O que há dentro de um disco de VM, pela saída de LOOK. `others`: tamanhos dos outros discos dela que não são scsi.
    Só cresce o que está no fim do disco: o espaço novo aparece ali e nada é mudado de lugar."""
    part = {m[1]: m[2] for m in re.finditer(r"^@(\w+)\n(.*?)(?=^@\w+\n|\Z)", text, re.M | re.S)}
    try:
        blk = [b for b in json.loads(part["lsblk"])["blockdevices"]]
        sys_ = {l.split()[0]: [int(x) for x in l.split()[1:4]] for l in part["sys"].splitlines()}
    except (KeyError, ValueError, IndexError):
        raise LookupError("agentread")
    report = lambda k: (json.loads(part[k])["report"][0][k[:-1]] if part.get(k, "").strip() else [])
    ids = {a: os.path.basename(b) for a, b in (l.split(" ", 1) for l in part.get("id", "").splitlines() if " " in l)}
    dev = ids.get(disk)
    if not dev:
        l = [b["kname"] for b in blk if b["type"] == "disk" and b["kname"] not in ids.values() and int(b["size"]) == size]
        if disk.startswith("scsi") or len(l) != 1 or size in others:
            raise LookupError("diskmatch")
        dev = l[0]
    if dev not in sys_:
        raise LookupError("diskmatch")
    tools, uuids = {os.path.basename(x) for x in part.get("tools", "").split()}, [b.get("uuid") for b in {b["kname"]: b for b in blk}.values() if b.get("uuid")]
    used, total = {}, {}
    for l in part.get("df", "").splitlines()[1:]:
        if m := re.match(r".+?\s+(\d+)\s+(\d+)\s+\d+\s+\S+\s+(/.*)$", l):
            used[m[3]], total[m[3]] = int(m[2]), int(m[1])
    whole = next(b for b in blk if b["kname"] == dev)
    parts = sorted((b for b in blk if b["type"] == "part" and b.get("pkname") == dev), key=lambda b: sum(sys_[b["kname"]][:2]))
    ext = next((b for b in parts if (b.get("parttype") or "") in ("0x5", "0xf", "0x85")), None)
    parts = [b for b in parts if b is not ext]
    real = sys_[dev][1] * 512
    last = parts[-1] if parts else whole
    tail = real - sum(sys_[last["kname"]][:2]) * 512 if parts else 0
    # o GPT guarda uma cópia no fim e as partições são alinhadas: menos de 4 MB não é sobra
    out = {"dev": dev, "real": real, "tail": tail if tail >= 4 << 20 else 0, "part": sys_[last["kname"]][2] if parts else None, "ext": None, "pv": None, "vg": None, "extent": 0, "vgfree": 0, "loose": False, "vols": []}
    if parts and ext and sys_[last["kname"]][2] > 4:
        out["ext"] = sys_[ext["kname"]][2]
    pvs = {os.path.basename(x["pv_name"]): x for x in report("pvs") if x["vg_name"]}

    def vol(b, name, end, lv=None):
        fs, at = b.get("fstype") or "", b.get("mountpoint") or ""
        why = ("notlast" if not end else "swap" if fs == "swap" else "fs" if fs not in TOOLS or uuids.count(b.get("uuid")) > 1 or "\\x" in at else "lv" if lv and lv["lv_attr"][0] not in "-"
               else "mount" if not at.startswith("/") else "tool" if TOOLS[fs] not in tools or parts and not {"sfdisk", "partx"} <= tools or lv and not {"pvresize", "lvextend"} <= tools else None)
        out["vols"].append({"id": name, "name": name, "dev": lv["lv_dm_path"] if lv else "/dev/" + b["kname"], "at": at if at.startswith("/") else "", "fs": fs, "size": int(b["size"]), "used": used.get(at),
                            "lv": bool(lv), "why": why})

    for b in parts or [whole]:
        end, vg = b is last, pvs.get(b["kname"], {}).get("vg_name")
        if not vg:
            vol(b, b["name"], end)
            # o disco cresceu com a máquina desligada: o sistema de arquivos ainda não ocupa a partição (o normal é perder uns 5%)
            out["loose"] = end and not out["vols"][-1]["why"] and int(b["size"]) - total.get(b.get("mountpoint"), 0) > int(b["size"]) * .08 + (64 << 20)
            continue
        if end:
            g = next(x for x in report("vgs") if x["vg_name"] == vg)
            out.update(pv=b["kname"], vg=vg, extent=int(g["vg_extent_size"]), vgfree=int(g["vg_free_count"]))
            slack = int(pvs[b["kname"]]["dev_size"]) - int(pvs[b["kname"]]["pv_size"]) - (1 << 20)
            out["tail"] += slack // out["extent"] * out["extent"] if slack >= out["extent"] else 0
        for x in report("lvs"):
            d = next((d for d in blk if d["name"] == os.path.basename(x["lv_dm_path"] or "-")), None)
            if x["vg_name"] == vg and d:
                vol(d, vg + "/" + x["lv_name"], end, x)
    return out


def own_disk(vmid, disk):
    """(máquina, disco do cartão, configuração): recusa pastas do host, CDs e discos que não existem mais."""
    g = known(vmid)
    conf = merged(*read_conf(g["type"], vmid))
    ok = isinstance(disk, str) and re.fullmatch(r"rootfs|mp\d{1,3}" if g["type"] == "lxc" else r"(?:ide|sata|scsi|virtio)\d{1,2}", disk) and disk in conf and "media=cdrom" not in conf[disk]
    c = disk_card(disk, conf[disk]) if ok else {}
    if not c.get("storage"):
        raise Refuse("nodisk")
    return g, c, conf


def read_disk(vmid, disk, inside=True):
    """O disco e os volumes dentro dele. `why`: por que não dá para ver ou dividir o que há dentro (o disco cresce assim mesmo)."""
    g, c, conf = own_disk(vmid, disk)
    ct, on = g["type"] == "lxc", is_on(g)
    out = {**c, "on": on, "why": None, "free": next((s["free"] for s in stores("rootdir" if ct else "images") if s["name"] == c["storage"]), None), "vols": []}
    if ct:
        used = None
        if on:
            m = re.search(r"\n\S.*?\s\d+\s+(\d+)\s+\d+\s+\S+\s+/", pct(vmid, "df", "-P", "-B1", c["at"]).stdout)
            used = int(m[1]) if m else None
        return {**out, "vols": [{"id": disk, "name": c["at"], "at": c["at"], "fs": "", "size": c["size"], "used": used, "lv": False, "why": None}]}
    if not on or not conf.get("ostype", "").startswith("l2") or not inside or not re.match(r"(enabled=)?1\b", conf.get("agent", "")):
        return {**out, "why": "off" if not on else "system" if not conf.get("ostype", "").startswith("l2") else "agent" if inside else "priv"}
    try:
        r = subprocess.run(["qm", "guest", "exec", str(vmid), "--timeout", "20", "--", "sh", "-c", LOOK], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=40)
        text = json.loads(r.stdout).get("out-data", "")
    except (ValueError, subprocess.TimeoutExpired):
        return {**out, "why": "agent"}
    try:
        return {**out, **inside_disk(text, disk, c["size"], [d["size"] for d in disks_of("qemu", conf) if d["id"] != disk and not d["id"].startswith("scsi")])}
    except LookupError as e:
        return {**out, "why": e.args[0] if e.args[0] in ("diskmatch", "agentread") else "agentread"}
    except (StopIteration, ValueError, TypeError):   # saída que não conheço: melhor não mexer lá dentro
        return {**out, "why": "agentread"}


def grow_disk(vmid, d, inside=True):
    """add: GB a mais no disco (0 = só dividir o que já sobra). share: {volume: MB}; fora do LVM o volume leva tudo."""
    editable(vmid)
    now = read_disk(vmid, d.get("disk"), inside)
    add, share = d.get("add"), d.get("share")
    if type(add) is not int or not 0 <= add <= 1 << 16 or not isinstance(share, dict) or any(type(v) is not int or v < 0 for v in share.values()):
        raise Refuse("diskadd")
    if d.get("size") != now["size"]:
        raise Refuse("diskchanged")
    if now["free"] is not None and add << 30 > now["free"]:
        raise Refuse("diskspace", name=now["storage"])
    share, vols, kind = {k: v for k, v in share.items() if v}, {v["id"]: v for v in now["vols"] if not v["why"]}, known(vmid)["type"]
    if not set(share) <= set(vols):
        raise Refuse("diskchanged")
    steps = [step("set", f"{kind}/{vmid}/resize", disk=d["disk"], size=f"+{add}G")] if add else []
    if kind == "qemu" and not now["why"] and (share or add and now["vg"]):
        lvm, extent = bool(now["vg"]), now["extent"]
        new = (add << 30) + now["tail"]
        units = {k: (v << 20) // extent if lvm else 0 for k, v in share.items()}
        # o alinhamento e os metadados podem levar até 2 extents: quem pediu "tudo" recebe um pouco menos
        if lvm and sum(units.values()) > new // extent + now["vgfree"] or not lvm and share and not new and not now["loose"]:
            raise Refuse("diskshare")
        steps.append([sys.executable, "-I", "-c", INSIDE, str(vmid), "sh", "-c", GROW, "sh", now["dev"], str(now["real"] + (add << 30)), str(now["ext"] or "") if new else "", str(now["part"] or "") if new else "",
                      now["pv"] or "" if new else "", *(x for k in share for x in (vols[k]["dev"], vols[k]["fs"], vols[k]["at"], now["vg"] or "", str(units[k])))])
    if not steps:
        raise Refuse("diskadd")
    return long_task(vmid, "grow", steps)


def move_form(vmid, disk):
    g, c, _ = own_disk(vmid, disk)
    return {**c, "on": is_on(g), "snapshots": g["conf"]["snapshots"], "to": [s for s in stores("rootdir" if g["type"] == "lxc" else "images") if s["name"] != c["storage"]]}


def move_disk(vmid, d):
    """Copia o disco para outro storage. O antigo fica guardado (`unusedN`) até alguém apagar."""
    editable(vmid)
    g, c, _ = own_disk(vmid, d.get("disk"))
    ct = g["type"] == "lxc"
    to = next((s for s in stores("rootdir" if ct else "images") if s["name"] == d.get("storage") and s["name"] != c["storage"]), None)
    if not to:
        raise Refuse("storage")
    if to["free"] < c["size"]:
        raise Refuse("diskspace", name=to["name"])
    if g["conf"]["snapshots"]:
        raise Refuse("movesnap")
    if ct and is_on(g):
        raise Refuse("stopfirst")
    return long_task(vmid, "move", [step("create", f"lxc/{vmid}/move_volume", volume=c["id"], storage=to["name"]) if ct else step("create", f"qemu/{vmid}/move_disk", disk=c["id"], storage=to["name"])])


def drop_disk(vmid, d):
    """Apaga um disco que a máquina não usa mais. `vol` confere que é o mesmo que a pessoa viu."""
    g, _ = editable(vmid)
    key, conf = d.get("disk"), merged(*read_conf(g["type"], vmid))
    if not isinstance(key, str) or not re.fullmatch(r"unused\d{1,3}", key) or not conf.get(key) or conf[key] != d.get("vol"):
        raise Refuse("nodisk")
    return long_task(vmid, "drop", [step("set", f"{g['type']}/{vmid}/config", delete=key)])


def plan_boot(ids, now):
    """Números de `order` para que o Proxmox siga a lista `ids`, mudando o mínimo: {vmid: número novo}.
    Ele liga por (order, vmid); quem não tem número fica por último. `now` = {vmid: order ou None}."""
    inf = float("inf")
    key = lambda v: (inf if now[v] is None else now[v], v)
    for pool in (ids, [v for v in ids if now[v] is not None], []):   # quem pode ficar com o número que tem
        best = {}   # vmid -> maior sequência que já está na ordem certa e termina nele
        for v in pool:
            best[v] = max((best[u] for u in best if key(u) < key(v)), key=len, default=[]) + [v]
        keep = set(max(best.values(), key=len, default=[]))
        new, low, run = {}, 0, []
        for v in [*ids, None]:
            if v is not None and v not in keep:
                run.append(v)
                continue
            high = inf if v is None else key(v)[0]
            if run:
                if low == inf or high - low <= len(run):
                    break   # não cabe entre os vizinhos
                step = 10 if high == inf else (high - low) / (len(run) + 1)
                new.update({u: int(low + step * (n + 1)) for n, u in enumerate(run)})
            low, run = high, []
        else:
            return {v: n for v, n in new.items() if n != now[v]}
    raise AssertionError("ordem")


def save_boot(ids):
    """Grava a ordem de partida de todas as máquinas de uma vez."""
    with lock:
        guests = {g["id"]: g for g in state["guests"]}
    if not isinstance(ids, list) or not all(type(v) is int for v in ids) or len(ids) != len(guests) or set(ids) != set(guests):
        raise Refuse("bootlist")
    confs = {}
    for v in ids:
        cur, new = read_conf(guests[v]["type"], v)
        confs[v] = startup({**cur, **new})
    todo = plan_boot(ids, {v: confs[v].get("order") for v in ids})

    def write(v):
        g, val = guests[v], ",".join(f"{k}={n}" for k, n in {**confs[v], "order": todo[v]}.items())
        try:   # a trava de uma VM hibernada não impede mudar só a ordem dela
            as_root("set", f"/nodes/{NODE}/{g['type']}/{v}/config", startup=val, **({"skiplock": 1} if g["type"] == "qemu" and g["lock"] == "suspended" else {}))
        except (Refuse, subprocess.TimeoutExpired) as e:
            return f"{v} ({g['name']}): {e.out['detail'] if isinstance(e, Refuse) else 'timeout'}"
    with ThreadPoolExecutor(4) as ex:
        bad = [x for x in ex.map(write, todo) if x]
    if bad:
        raise Refuse("bootsome", detail="; ".join(bad)[:600])
    return len(todo)


# Reinício do host: agora ou por um timer do systemd, que sobrevive ao painel e some sozinho se o host reiniciar antes
RESTART_FILE, RESTART_UNIT = DATA / "reinicio.json", "painel-pve-reinicio"


# Com pausa: em cada CT e VM ligados, um container por vez, com o perfil padrão dele; as máquinas, ao mesmo tempo. Só então o host reinicia.
SLOW_RESTART = """each() { for v in $(pct list | awk 'NR>1 && $2=="running" {print $1}'); do
  (pct exec $v -- test -x /usr/local/sbin/neon-pace && timeout 3600 pct exec $v -- sh /usr/local/sbin/neon-pace $1) </dev/null >/dev/null 2>&1 &
done
for v in $(qm list | awk 'NR>1 && $3=="running" {print $1}'); do
  timeout 3620 qm guest exec $v --timeout 3600 -- sh -c "[ ! -x /usr/local/sbin/neon-pace ] || sh /usr/local/sbin/neon-pace $1" </dev/null >/dev/null 2>&1 &
done; wait; }
if [ "$1" = resume ]; then each resume; exit; fi
each stop
pvesh create "$1" --command reboot || { each resume; exit 1; }"""


def planned_restart():
    try:
        d = json.loads(RESTART_FILE.read_text())
    except (OSError, ValueError):
        return None
    on = lambda kind: subprocess.run(["systemctl", "is-active", "--quiet", RESTART_UNIT + kind], timeout=10).returncode == 0
    if on(".timer"):
        return d
    if d.get("slow") and on(".service"):
        return {**d, "closing": True}
    RESTART_FILE.unlink(missing_ok=True)
    return None


def cancel_restart():
    now = planned_restart()
    RESTART_FILE.unlink(missing_ok=True)
    subprocess.run(["systemctl", "stop", RESTART_UNIT + ".timer"], capture_output=True, timeout=20)
    if now and now.get("closing"):   # já estava fechando os containers: para e religa o que fechou
        subprocess.run(["systemctl", "stop", RESTART_UNIT + ".service"], capture_output=True, timeout=30)
        subprocess.Popen(["sh", "-c", SLOW_RESTART, "sh", "resume"], stdin=subprocess.DEVNULL, start_new_session=True)


def restart_host(user, at, slow=False):
    """`at` = hora em segundos, ou None para já; `slow` = fecha antes os containers, um por vez."""
    path = f"/nodes/{NODE}/status"
    if type(slow) is not bool:
        raise Refuse("invalid")
    if at is None and not slow:
        cancel_restart()
        return as_root("create", path, command="reboot")
    if at is not None and (type(at) is not int or not time.time() + 30 <= at <= time.time() + 366 * 86400):
        raise Refuse("when")
    cancel_restart()
    r = subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=" + RESTART_UNIT, *([f"--on-calendar=@{at}", "--timer-property=AccuracySec=1s"] if at else ["--no-block"]),
                        *(["sh", "-c", SLOW_RESTART.replace("$", "$$"), "sh", path] if slow else ["pvesh", "create", path, "--command", "reboot"])], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
    if r.returncode:
        raise Refuse("proxmox", detail=(r.stderr.strip() or "?")[:300])
    write_private(RESTART_FILE, {"at": at or round(time.time()), "user": user, "slow": slow})


# ---------- unidades de disco: ejetar as de USB e as opções de TRIM ----------
HIDDEN_FILE = DATA / "unidades-ocultas.json"   # ejetadas que o dono tirou da lista: unidade -> [porta, número] em que ela estava
DRIVES_FILE = DATA / "unidades.json"   # ejetadas por aqui: unidade -> o que abrir de novo
USB_DEVICES = Path("/sys/bus/usb/devices")
MONTHLY = "org.debian:periodic-trim"   # a opção que o TRIM mensal do pacote do ZFS lê em cada pool
MONTHLY_SCRIPT = Path("/usr/lib/zfs-linux/trim")
SYSTEM_DIRS = {"/", "/boot", "/boot/efi", "/usr", "/var", "/var/lib", "/var/lib/vz", "/etc/pve", "[SWAP]"}
drives = {"usb": [], "gone": [], "job": None}   # o resumo que vai no estado da página
drive_lock = threading.Lock()


def tool(*cmd, timeout=60):
    """Um comando do host; levanta RuntimeError com a mensagem dele."""
    r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=timeout, env={**E, "LC_ALL": "C.UTF-8"})
    if r.returncode:
        raise RuntimeError((r.stderr.strip() or r.stdout.strip() or f"{cmd[0]}: {r.returncode}")[:300])
    return r.stdout


def lsblk():
    return json.loads(tool("lsblk", "-J", "-b", "-o", "NAME,KNAME,PATH,SIZE,TYPE,TRAN,MODEL,SERIAL,FSTYPE,LABEL,UUID,MOUNTPOINTS,MAJ:MIN,DISC-MAX,ROTA"))["blockdevices"]


def nodes_of(d):
    """O disco e tudo o que está em cima dele: partições, LVM, criptografia, RAID."""
    return [d] + [n for c in d.get("children") or [] for n in nodes_of(c)]


def is_usb(d):
    return d.get("tran") == "usb"


def drive_id(d):
    # muitas caixas USB têm número de série genérico: entram também o modelo, o tamanho e o que há dentro
    return hashlib.sha256("|".join(str(x) for x in (d.get("serial"), d.get("model"), d["size"], *sorted(n["uuid"] for n in nodes_of(d) if n.get("uuid") and n["type"] in ("disk", "part")))).encode()).hexdigest()[:16]


def drive_name(d):
    """O modelo e, entre parênteses, o nome que o dono deu às partições (ou ao pool)."""
    labels = list(dict.fromkeys(n["label"].strip() for n in nodes_of(d) if (n.get("label") or "").strip()))
    return " ".join((d.get("model") or d["name"]).replace("_", " ").split())[:60] + (f" ({', '.join(labels[:3])[:60]})" if labels else "")


def physical():
    return [d for d in lsblk() if d["type"] == "disk" and int(d["size"] or 0) and not re.match(r"zd|loop|ram|nbd|rbd|drbd", d["name"])]


def host_mounts():
    """[(origem, pasta)] do host, na ordem em que foram montadas."""
    text = lambda s: re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), s)
    return [(text(l.split()[0]), text(l.split()[1])) for l in Path("/proc/self/mounts").read_text().splitlines()]


def in_pool(name, pool):
    return name == pool or name.startswith((pool + "/", pool + "@"))


def open_pools():
    """Pools ZFS abertos: nome -> discos (caminhos reais)."""
    try:
        names = tool("zpool", "list", "-H", "-o", "name").split()
        return {n: [os.path.realpath(w) for l in tool("zpool", "status", "-LP", n).splitlines() for w in l.split()[:1] if w.startswith("/dev/")] for n in names}
    except (OSError, RuntimeError):
        return {}


def volume_groups():
    """Grupos do LVM: nome -> discos."""
    out = {}
    try:
        for l in tool("pvs", "--noheadings", "--separator", "|", "-o", "vg_name,pv_name").splitlines():
            g, dev = l.strip().split("|")
            if g:
                out.setdefault(g, []).append(os.path.realpath(dev))
    except (OSError, RuntimeError, ValueError):
        pass
    return out


def contents(d, pools, groups, mounts):
    """O que está aberto no disco: pools, grupos LVM e pastas montadas; e por que não dá para ejetar, se for o caso."""
    nodes = nodes_of(d)
    paths = {os.path.realpath(n["path"]) for n in nodes}
    mine = {p for p, devs in pools.items() if paths & set(devs)}
    vgs = {g for g, devs in groups.items() if paths & set(devs)}
    at = [m for n in nodes for m in n.get("mountpoints") or [] if m]
    at += [m for src, m in mounts if any(in_pool(src, p) for p in mine)]
    why = None
    if SYSTEM_DIRS & set(at):
        why = "drivesystem"
    elif any(set(pools[p]) - paths for p in mine) or any(set(groups[g]) - paths for g in vgs):
        why = "driveshared"
    return {"pools": sorted(mine), "groups": sorted(vgs), "mounts": list(dict.fromkeys(at)), "why": why}


def find_drive(uid):
    for d in physical():
        if drive_id(d) == uid:
            return d
    raise Refuse("drivegone")


def storages_on(c):
    """Storages do Proxmox que ficam nesse disco."""
    devs = {os.stat(m).st_dev for m in c["mounts"] if m.startswith("/") and os.path.isdir(m)}
    out = []
    for x in storage_list():
        if x.get("disable") or x.get("nodes") and NODE not in x["nodes"].split(","):
            continue
        t = x.get("type")
        if t == "zfspool":
            on = any(in_pool(x.get("pool", ""), p) for p in c["pools"])
        elif t in ("lvm", "lvmthin"):
            on = x.get("vgname") in c["groups"]
        else:
            path = x.get("path") if t in ("dir", "btrfs") else None
            try:
                on = bool(path) and os.stat(path).st_dev in devs
            except OSError:
                on = False
        if on:
            out.append(x["storage"])
    return out


def born(pid):
    """Início do processo, em tiques desde o boot: com o PID, identifica o processo mesmo se o número for reaproveitado."""
    return int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19])


def host_proc(pid, group):
    base = Path(f"/proc/{pid}")
    unit = re.search(r"/([^/\n]+\.service)(?:/|$)", group, re.M)
    cmd = (base / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace").strip()
    return {"pid": pid, "start": born(pid), "name": (base / "comm").read_text().strip(), "cmd": cmd[:300], "unit": unit and unit[1] or None}


def mount_rows(text):
    """mountinfo -> [(id, pai, maj:min, origem, {"shared": grupo, "master": grupo})]"""
    out = []
    for l in text.splitlines():
        a, b = l.split(" - ", 1)
        a = a.split()
        out.append((a[0], a[1], a[2], b.split()[1], dict(x.split(":", 1) for x in a[6:] if ":" in x)))
    return out


def held_by(spaces, host, mine):
    """Donos com uma pasta deste disco presa neles. Se a pasta fica dentro de outra que acompanha o host, ela sai junto quando
    o host desmonta, e não prende. `spaces`: [(dono, linhas)]; `mine(linha)`: a linha é deste disco?"""
    peers = {x[0]: x[4].get("shared") for x in host}
    reach = {peers.get(x[1]) for x in host if mine(x)} - {None}
    grew = bool(reach)
    while grew:   # um container dentro do outro: o grupo de um segue o do outro
        more = {x[4]["shared"] for _, rows in spaces for x in rows if x[4].get("master") in reach and "shared" in x[4]} - reach
        reach |= more
        grew = bool(more)
    held = set()
    for owner, rows in spaces:
        by = {x[0]: x[4] for x in rows}
        if any(mine(x) and not {by.get(x[1], {}).get("master"), by.get(x[1], {}).get("shared")} & reach for x in rows):
            held.add(owner)
    return held


def drive_users(d, c):
    """Quem está usando o disco agora: (máquinas, programas do host). Olha os processos, então vale para qualquer máquina e programa."""
    nodes, zvols = nodes_of(d), []
    for link in glob.glob("/dev/zvol/**", recursive=True):
        if any(in_pool(link[10:], p) for p in c["pools"]) and not os.path.isdir(link):
            zvols.append(os.path.realpath(link))
    zvols += [p for z in zvols for p in glob.glob(z + "p*")]
    blocks = {n["maj:min"].strip() for n in nodes}
    rdevs = {os.makedev(*map(int, b.split(":"))) for b in blocks}
    for z in zvols:
        try:
            rdevs.add(os.stat(z).st_rdev)
        except OSError:
            pass
    files = {os.stat(m).st_dev for m in c["mounts"] if m.startswith("/") and os.path.isdir(m)}
    guests, procs, seen, spaces, here = set(), [], set(), [], os.readlink("/proc/self/ns/mnt")
    for pid in filter(str.isdigit, os.listdir("/proc")):
        base = f"/proc/{pid}/"
        try:
            if int(pid) == os.getpid():
                continue
            group = Path(base + "cgroup").read_text()
            m = re.search(r"/lxc/(\d+)(?:/|$)|/qemu\.slice/(\d+)\.scope", group, re.M)
            owner = m and int(m[1] or m[2])
            if owner in guests:
                continue
            ns = os.readlink(base + "ns/mnt")
            if owner and ns != here:
                if ns not in seen:
                    seen.add(ns)
                    spaces.append((owner, mount_rows(Path(base + "mountinfo").read_text())))
            used = False
            for l in ["cwd", "root", "exe", *("fd/" + f for f in os.listdir(base + "fd"))]:
                try:
                    s = os.stat(base + l)
                except OSError:
                    continue
                if s.st_dev in files or stat.S_ISBLK(s.st_mode) and s.st_rdev in rdevs:
                    used = True
                    break
            if used:
                guests.add(owner) if owner else procs.append(host_proc(int(pid), group))
        except (OSError, ValueError, IndexError):   # o processo acabou no meio da leitura
            continue
    # a pasta do host dentro do container continua presa mesmo se o host a desmontar
    guests |= held_by(spaces, mount_rows(Path("/proc/self/mountinfo").read_text()), lambda x: x[2] in blocks or any(in_pool(x[3], p) for p in c["pools"]))
    return sorted(guests), sorted(procs, key=lambda x: (x["name"], x["pid"]))


def guest_names(ids):
    with lock:
        names = {g["id"]: g["name"] for g in state["guests"]}
    return [{"id": i, "name": names.get(i) or str(i)} for i in ids]


def drive_use(uid):
    """Para a janela de confirmação: o que fecha e quem precisa parar."""
    d = find_drive(uid)
    c = contents(d, open_pools(), volume_groups(), host_mounts())
    if not is_usb(d):
        raise Refuse("drivenousb")
    if c["why"]:
        raise Refuse(c["why"])
    guests, procs = drive_users(d, c)
    return {"id": uid, "name": drive_name(d), "size": int(d["size"]), "guests": guest_names(guests), "procs": procs, "storages": storages_on(c),
            "pools": c["pools"], "mounts": [m for m in c["mounts"] if m.startswith("/")]}


def read_ejected():
    try:
        return json.loads(DRIVES_FILE.read_text())
    except (OSError, ValueError):
        return {}


def note_ejected(uid, rec):
    l = read_ejected()
    l.pop(uid, None)
    if rec:
        l[uid] = rec
    write_private(DRIVES_FILE, l)


def usb_port(d):
    """[porta, número] do aparelho USB deste disco. O número muda cada vez que o cabo é ligado."""
    for part in reversed(os.path.realpath(f"/sys/block/{d['kname']}/device").split("/")):
        if re.fullmatch(r"\d+-[\d.]+", part):
            return [part, usb_number(part)]
    return None


def usb_number(port):
    try:
        return int((USB_DEVICES / port / "devnum").read_text())
    except (OSError, ValueError):
        return None


def still_plugged(rec):
    """Onde a unidade ejetada continua ligada, ou None se já saiu do USB: o disco some ao ejetar, o aparelho só ao tirar."""
    port = rec.get("port")
    if port:
        return port if usb_number(port[0]) == port[1] else None
    for f in USB_DEVICES.glob("*/serial"):
        try:
            if rec.get("serial") and f.read_text().strip() == rec["serial"]:
                return [f.parent.name, usb_number(f.parent.name)]
        except OSError:
            continue
    return None


def read_hidden():
    try:
        return json.loads(HIDDEN_FILE.read_text())
    except (OSError, ValueError):
        return {}


def hide_drive(uid):
    """Tira uma unidade ejetada da lista até ela ser ligada de novo."""
    rec = read_ejected().get(uid)
    if not rec:
        raise Refuse("drivegone")
    here = next((d for d in physical() if drive_id(d) == uid), None)
    write_private(HIDDEN_FILE, {**{k: v for k, v in read_hidden().items() if k in read_ejected()}, uid: usb_port(here) if here else still_plugged(rec)})
    read_drives()


def prop(*cmd):
    try:
        return tool(*cmd).strip()
    except (OSError, RuntimeError):
        return ""


# como ler um sistema de arquivos sem gravar nada nele, nem o diário
LOOK = {"vfat": "ro", "exfat": "ro", "ntfs": "ro", "ext2": "ro", "ext3": "ro,noload", "ext4": "ro,noload", "xfs": "ro,norecovery,nouuid", "btrfs": "ro,rescue=nologreplay"}
LOOK_SCRIPT = 'mount -t "$1" -o "$2,nosuid,nodev,noexec" "$3" "$4" && df -B1 --output=used,avail "$4"; r=$?; umount "$4"; exit $r'
space_seen = {}   # id -> última leitura de espaço de cada unidade USB


def drive_space(d, look=False):
    """Espaço das partições e pools abertos: {"used", "total"} ou None. Com look, o que ninguém montou é aberto por um
    instante, só para leitura e fora da vista do resto do host."""
    used = free = 0
    for n in {n["path"]: n for n in nodes_of(d)}.values():
        at, kind = next((m for m in n.get("mountpoints") or [] if m and m.startswith("/")), None), n.get("fstype")
        if kind == "zfs_member":
            out = prop("zfs", "list", "-H", "-p", "-o", "used,available", n["label"]) if n.get("label") else ""
        elif at:
            out = prop("df", "-B1", "--output=used,avail", at)
        elif look and kind in LOOK:
            with tempfile.TemporaryDirectory(prefix="painel-") as tmp:
                out = prop("unshare", "-m", "sh", "-c", LOOK_SCRIPT, "sh", "ntfs3" if kind == "ntfs" else kind, LOOK[kind], n["path"], tmp)
        else:
            continue
        v = out.split()[-2:]
        if len(v) == 2 and all(x.isdigit() for x in v):
            used, free = used + int(v[0]), free + int(v[1])
    return {"used": used, "total": used + free} if used + free else None


def watch_space(d):
    """Espaço de uma unidade USB aberta. A que ninguém montou só é lida quando aparece ou depois de gravarem nela."""
    uid, base = drive_id(d), Path(f"/sys/block/{d['kname']}")
    try:
        mark = [(base / "diskseq").read_text().strip(), (base / "stat").read_text().split()[6]]
    except (OSError, IndexError):
        mark = []
    old = space_seen.get(uid) or {}
    now = drive_space(d)
    if now:
        space_seen[uid] = {"mark": mark, "tried": True, "space": now}
    elif old.get("mark") != mark:   # espera uma volta parada antes de ler
        space_seen[uid] = {"mark": mark, "tried": False, "space": old.get("space")}
    elif not old.get("tried") and not (drives["job"] or {}).get("on"):
        old["tried"] = True
        if not any(drive_users(d, contents(d, open_pools(), volume_groups(), host_mounts()))):
            old["space"] = drive_space(d, look=True)
    return space_seen.get(uid, {}).get("space")


def describe(d, c):
    """O que é preciso para abrir tudo de novo depois."""
    rec = {"name": drive_name(d), "serial": d.get("serial"), "port": usb_port(d), "size": int(d["size"]), "at": round(time.time()), "groups": c["groups"], "storages": storages_on(c), "mounts": [], "pools": [], "space": drive_space(d, look=True)}
    if m := re.search(r"/host(\d+)/", os.path.realpath(f"/sys/block/{d['kname']}/device") + "/"):
        rec["host"] = int(m[1])
    for p in c["pools"]:
        v = {k: prop("zpool", "get", "-H", "-o", "value", k, p) for k in ("guid", "cachefile", "readonly")}
        rec["pools"].append({"name": p, **v})
    for n in nodes_of(d):
        for m in n.get("mountpoints") or []:
            if m and m.startswith("/") and n.get("uuid") and not any(x[1] == m for x in rec["mounts"]):
                rec["mounts"].append([n["uuid"], m, n.get("fstype") or "auto", prop("findmnt", "-n", "-o", "VFS-OPTIONS", "--mountpoint", m).splitlines()[0:1]])
    return rec


def close_pool(pool):
    """Fecha o pool. O Proxmox pode montar tudo de novo no meio do caminho, então tenta algumas vezes."""
    for left in (3, 2, 1, 0):
        try:
            for src, m in reversed(host_mounts()):
                if in_pool(src, pool):
                    tool("umount", m)
            tool("zpool", "export", pool, timeout=300)
            time.sleep(2)
            if pool not in open_pools():
                return
        except RuntimeError:
            if not left:
                raise
            time.sleep(2)
    raise RuntimeError(f"zpool export {pool}")


def close_tree(n, c):
    """Fecha de cima para baixo: pastas, LVM, criptografia, RAID."""
    for m in [m for _, m in reversed(host_mounts()) if m in (n.get("mountpoints") or [])]:
        tool("umount", m, timeout=300)
    for k in n.get("children") or []:
        close_tree(k, c)
    if n.get("fstype") == "LVM2_member":
        for g, devs in volume_groups().items():
            if g in c["groups"] and os.path.realpath(n["path"]) in devs:
                tool("vgchange", "-an", g)
    if n["type"] == "crypt":
        tool("dmsetup", "remove", n["name"])
    elif n["type"].startswith("raid"):
        tool("mdadm", "--stop", n["path"])


def detach(kname):
    """Grava o que falta e solta a unidade do sistema: a partir daí ela pode ser tirada."""
    tool("sync", timeout=300)
    tool("blockdev", "--flushbufs", "/dev/" + kname, timeout=300)
    dev = Path(f"/sys/block/{kname}/device")
    for f in dev.glob("scsi_disk/*/manage_system_start_stop"):   # disco de prato: para o motor antes de soltar
        try:
            f.write_text("1")
        except OSError:
            pass
    (dev / "delete").write_text("1")
    for _ in range(50):
        if not os.path.exists(f"/sys/block/{kname}"):
            return
        time.sleep(.2)
    raise RuntimeError(f"{kname}: delete")


def reopen(rec):
    """Abre o que foi fechado: LVM, pools, pastas e storages."""
    for g in rec["groups"]:
        tool("vgchange", "-ay", g)
    now = open_pools()
    for p in rec["pools"]:
        if p["name"] not in now:
            opts = [x for k in ("cachefile", "readonly") for x in ("-o", f"{k}={p[k]}") if p.get(k) in ("none", "on")]
            tool("zpool", "import", "-d", "/dev/disk/by-id", "-d", "/dev", *opts, p["guid"] or p["name"], timeout=300)
            prop("zfs", "load-key", "-r", p["name"])   # só abre as que têm a chave num arquivo
            for ds in prop("zfs", "list", "-H", "-r", "-t", "filesystem", "-o", "name,encryption,canmount,mounted", p["name"]).splitlines():
                n, enc, can, on = ds.split("\t")
                if enc != "off" and can == "on" and on == "no":
                    prop("zfs", "mount", n)
    for uuid, m, kind, opts in rec["mounts"]:
        if not os.path.ismount(m):
            os.makedirs(m, exist_ok=True)
            tool("mount", "-t", kind, *(["-o", opts[0]] if opts else []), "UUID=" + uuid, m)
    for s in rec["storages"]:
        as_root("set", f"/storage/{s}", disable=0)


def drive_job(uid, act, name, work):
    """Um trabalho por vez, em segundo plano; a página acompanha pelo estado."""
    with drive_lock:
        if (drives["job"] or {}).get("on"):
            raise Refuse("drivebusy")
        job = drives["job"] = {"id": uid, "act": act, "name": name, "stage": "start", "on": True, "time": time.time()}

    def go():
        try:
            work(job)
        except Exception as e:
            job["error"] = getattr(e, "out", None) or {"error": "drivefail", "detail": str(e)[:300] or type(e).__name__}
        job.update(on=False, time=time.time())
        print(f"unidade {name!r} acao={act!r} resultado={job.get('error') or 'ok'}", flush=True)
        read_drives()
        poke.set()
    threading.Thread(target=go, daemon=True).start()


def proc_names(procs):
    return ", ".join(sorted({x["name"] for x in procs})[:8])


def end_proc(uid, pid, start, force):
    """Encerra um programa do host que esteja usando este disco, e só ele: pede para fechar ou, com force, mata. Devolve se ele acabou."""
    if type(pid) is not int or type(start) is not int or type(force) is not bool:
        raise Refuse("invalid")
    try:
        fd = os.pidfd_open(pid)   # segura o processo: o número não pode passar para outro
    except (OSError, ValueError, OverflowError):
        return True
    try:
        if not any((x["pid"], x["start"]) == (pid, start) for x in drive_use(uid)["procs"]):
            return True   # já largou o disco
        if pid == 1:
            raise Refuse("invalid")
        try:
            signal.pidfd_send_signal(fd, signal.SIGKILL if force else signal.SIGTERM)
        except ProcessLookupError:
            return True
        return bool(select.select([fd], [], [], 5)[0])
    finally:
        os.close(fd)


def eject(uid):
    use = drive_use(uid)
    if use["procs"]:
        raise Refuse("driveprocs", names=proc_names(use["procs"]))
    if use["guests"]:
        raise Refuse("driveguests", names=", ".join(g["name"] for g in use["guests"]))

    def work(job):
        d = find_drive(uid)
        c = contents(d, open_pools(), volume_groups(), host_mounts())
        if c["why"]:
            raise Refuse(c["why"])
        guests, procs = drive_users(d, c)   # pode ter mudado desde a pergunta
        if guests or procs:
            raise Refuse("driveprocs", names=", ".join([g["name"] for g in guest_names(guests)] + ([proc_names(procs)] if procs else [])))
        rec = describe(d, c)
        job["stage"] = "close"
        try:
            for s in rec["storages"]:   # sem isto o Proxmox abre o pool de novo em segundos
                as_root("set", f"/storage/{s}", disable=1)
            for p in c["pools"]:
                close_pool(p)
            close_tree(d, c)
            if open_pools().keys() & set(c["pools"]):
                raise RuntimeError("zpool")
            job["stage"] = "detach"
            note_ejected(uid, rec)
            detach(d["kname"])
        except Exception:
            note_ejected(uid, None)
            try:
                reopen(rec)
            except Exception as e:
                print("reabrir:", repr(e), file=sys.stderr, flush=True)
            raise
    drive_job(uid, "eject", use["name"], work)


def attach(uid):
    rec = read_ejected().get(uid)
    if not rec:
        raise Refuse("drivegone")

    def work(job):
        job["stage"] = "find"
        here = lambda: any(drive_id(d) == uid for d in physical())
        if not here() and rec.get("host") is not None:   # continua no cabo: pede ao kernel que procure de novo
            try:
                Path(f"/sys/class/scsi_host/host{rec['host']}/scan").write_text("- - -")
            except OSError:
                pass
        for _ in range(30):
            if here():
                break
            time.sleep(.5)
        else:
            raise Refuse("driveabsent")
        prop("udevadm", "settle", "--timeout=10")
        job["stage"] = "open"
        reopen(rec)
        note_ejected(uid, None)
    drive_job(uid, "attach", rec["name"], work)


def monthly_on(pool, devs, disks):
    """O TRIM mensal deste pool: ligado, desligado ou None quando o host não tem esse recurso."""
    if MONTHLY_SCRIPT.exists():
        v = prop("zfs", "get", "-H", "-o", "value", MONTHLY, pool)
        # sem escolha, o pacote só faz nos pools que ficam inteiros em NVMe
        return v == "enable" or v in ("-", "auto") and bool(devs) and all(any(x["path"] == e and d.get("tran") == "nvme" for d in disks for x in nodes_of(d)) for e in devs)
    if Path("/usr/lib/systemd/system/zfs-trim-monthly@.timer").exists():
        return subprocess.run(["systemctl", "is-enabled", "--quiet", f"zfs-trim-monthly@{pool}.timer"], timeout=10).returncode == 0
    return None


def trim_state(pool):
    """(em andamento, último TRIM) pelo zpool status -t."""
    text = prop("zpool", "status", "-t", pool)
    done = re.findall(r"trimmed, completed at ([^)]+)\)", text)
    try:
        last = max(round(time.mktime(time.strptime(" ".join(x.split()), "%a %b %d %H:%M:%S %Y"))) for x in done) if done else None
    except ValueError:
        last = None
    return bool(re.search(r"\(\d+% trimmed, started", text)), last


def fstrim_timer():
    r = subprocess.run(["systemctl", "is-enabled", "fstrim.timer"], capture_output=True, text=True, timeout=10).stdout.strip()
    return r == "enabled" if r in ("enabled", "disabled") else None


def drive_page():
    """Todas as unidades, para a janela."""
    disks, pools, groups, mounts, out = physical(), open_pools(), volume_groups(), host_mounts(), []
    trims = lambda devs: any(int(d.get("disc-max") or 0) for d in disks if set(devs) & {os.path.realpath(n["path"]) for n in nodes_of(d)})
    for d in disks:
        c, usb = contents(d, pools, groups, mounts), is_usb(d)
        l = []
        for p in c["pools"]:
            run_, last = trim_state(p)
            l.append({"name": p, "trim": trims(pools[p]), "auto": prop("zpool", "get", "-H", "-o", "value", "autotrim", p) == "on",
                      "month": monthly_on(p, pools[p], disks), "running": run_, "last": last, "disks": len(pools[p])})
        fs = [{"type": n["fstype"], "label": n.get("label"), "at": [m for m in n.get("mountpoints") or [] if m]} for n in nodes_of(d)
              if n.get("fstype") and not n["fstype"].endswith("_member") and n["fstype"] != "swap" and not (n["type"] == "lvm" and not any(n.get("mountpoints") or []))]
        out.append({"id": drive_id(d), "name": drive_name(d), "dev": d["name"], "size": int(d["size"]), "tran": d.get("tran"), "usb": usb, "trim": bool(int(d.get("disc-max") or 0)),
                    "pools": l, "fs": fs, "groups": c["groups"], "system": c["why"] == "drivesystem", "why": c["why"] if usb else None})
    return {"drives": sorted(out, key=lambda x: (x["usb"], x["dev"])), "gone": drives["gone"], "job": drives["job"], "weekly": fstrim_timer()}


def trim_action(d):
    """Opções de TRIM: {"pool", "what": "auto"|"month"|"now", "on"} num pool, {"weekly": bool} nos outros sistemas de arquivos, {"id", "what": "now"} num disco sem ZFS."""
    if "weekly" in d:
        if type(d["weekly"]) is not bool or fstrim_timer() is None:
            raise Refuse("invalid")
        tool("systemctl", "enable" if d["weekly"] else "disable", "--now", "fstrim.timer")
        return
    what, on, pool = d.get("what"), d.get("on"), d.get("pool")
    if pool is None and what == "now":
        disk = find_drive(d.get("id"))
        at = [m for n in nodes_of(disk) for m in (n.get("mountpoints") or [])[:1] if m and m.startswith("/") and n.get("fstype") != "zfs_member"]
        if not at or not int(disk.get("disc-max") or 0):
            raise Refuse("notrim")
        for m in at:
            tool("fstrim", m, timeout=600)
        return
    pools = open_pools()
    if pool not in pools or what not in ("auto", "month", "now") or what != "now" and type(on) is not bool:
        raise Refuse("invalid")
    disks = physical()
    if on is not False and not any(int(x.get("disc-max") or 0) for x in disks if set(pools[pool]) & {os.path.realpath(n["path"]) for n in nodes_of(x)}):
        raise Refuse("notrim")
    if what == "auto":
        tool("zpool", "set", f"autotrim={'on' if on else 'off'}", pool)
    elif what == "now":
        if not trim_state(pool)[0]:
            tool("zpool", "trim", pool)
    elif MONTHLY_SCRIPT.exists():
        tool("zfs", "set", f"{MONTHLY}={'enable' if on else 'disable'}", pool)
    elif monthly_on(pool, pools[pool], disks) is None:
        raise Refuse("invalid")
    else:
        tool("systemctl", "enable" if on else "disable", "--now", f"zfs-trim-monthly@{pool}.timer")


def drive_action(path, d, user):
    require(user, "drives")
    try:
        if path.endswith("/ejetar"):
            eject(d.get("id"))
        elif path.endswith("/abrir"):
            attach(d.get("id"))
        elif path.endswith("/tirar"):
            hide_drive(d.get("id"))
            poke.set()
        elif path.endswith("/encerrar"):
            gone = end_proc(d.get("id"), d.get("pid"), d.get("start"), d.get("force", False))
            print(f"unidade encerrar pid={d.get('pid')} force={d.get('force', False)} usuario={user!r} acabou={gone}", flush=True)
            return {"gone": gone}
        else:
            trim_action(d)
    except RuntimeError as e:
        raise Refuse("drivefail", detail=str(e))
    return {"ok": True}


def read_drives():
    disks = physical()
    here, gone, hidden = {drive_id(d): d for d in disks}, read_ejected(), read_hidden()
    at = {k: usb_port(here[k]) if k in here else still_plugged(r) for k, r in gone.items()}   # quem já saiu do USB sai da lista
    drives["usb"] = [{"id": drive_id(d), "name": drive_name(d), "size": int(d["size"]), "space": watch_space(d)} for d in disks if is_usb(d) and drive_id(d) not in gone]
    drives["gone"] = [{"id": k, "name": r["name"], "size": r["size"], "at": r["at"], "here": k in here, "space": r.get("space")} for k, r in gone.items() if (k in here or at[k]) and not (k in hidden and hidden[k] == at[k])]


def poll_drives():
    while True:
        try:
            if watching():
                read_drives()
        except Exception as e:
            print("unidades:", repr(e), file=sys.stderr, flush=True)
        time.sleep(5)


# ---------- atualizações dos pacotes do host ----------
APT_EVERY = 6 * 3600          # de quanto em quanto tempo procura atualizações
APT_UNIT = "painel-pve-apt"
APT_LOG, APT_DONE, APT_STAMP = DATA / "apt.log", DATA / "apt.fim", DATA / "apt.lido"
# fica com os arquivos de configuração do dono e não pergunta nada; apt upgrade não serve no Proxmox, só o full-upgrade
APT_RUN = ["env", "DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "NEEDRESTART_MODE=l", "LC_ALL=C.UTF-8",
           "apt-get", "-y", "-q", "-o", "DPkg::Lock::Timeout=120", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]
APT_CORE = {"proxmox-ve", "pve-manager", "qemu-server", "pve-container", "pve-qemu-kvm"}   # se sair um destes, o Proxmox para de funcionar
apt = {"list": [], "checked": None, "busy": False, "error": None, "job": None, "kernel": None, "restart": None}
# o que só vale depois de reiniciar: o sistema pediu, ou há programas ainda rodando arquivos que já foram trocados (os dos containers têm outra raiz e não contam)
APT_STALE = r"""
[ -e /run/reboot-required ] && echo ASKED
for m in $(grep -lsE ' r-xp .* /(usr|lib[0-9]*|s?bin)/.* \(deleted\)$' /proc/[0-9]*/maps); do
  p=${m%/maps}; [ "$p/root/" -ef / ] && echo "OLD|$(cat "$p/comm" 2>/dev/null)"
done | sort -u | head -n 12
"""
apt_poke, apt_lock = threading.Event(), threading.Lock()


def apt_details(l):
    """Tamanhos e página de cada pacote, pelo apt-cache."""
    out = {}
    text = prop("env", "LC_ALL=C.UTF-8", "apt-cache", "show", "--no-all-versions", *(f"{x['Package']}={x['Version']}" for x in l)) if l else ""
    for block in text.split("\n\n"):
        f = dict(re.findall(r"^(Package|Size|Installed-Size|Homepage): (.+)$", block, re.M))
        if f.get("Package"):
            out[f["Package"]] = {"size": int(f.get("Size") or 0), "disk": int(f.get("Installed-Size") or 0) * 1024, "url": f["Homepage"] if re.match(r"https?://", f.get("Homepage", "")) else None}
    return out


def newer_kernel():
    """O kernel mais novo instalado, se não for o que está rodando: ele só vale depois de reiniciar."""
    key = lambda v: [int(x) for x in re.findall(r"\d+", v)]
    l = sorted((p.name[8:] for p in Path("/boot").glob("vmlinuz-*-pve")), key=key)
    now = os.uname().release
    return l[-1] if l and now.endswith("-pve") and key(l[-1]) > key(now) else None


def restart_need(text, kernel):
    """Por que a máquina precisa reiniciar, ou None."""
    old = [x for x in re.findall(r"^OLD\|(.+)$", text, re.M)]
    return {"asked": bool(re.search("^ASKED$", text, re.M)), "old": old} if old or kernel or re.search("^ASKED$", text, re.M) else None


def read_restart():
    apt["kernel"] = newer_kernel()
    r = subprocess.run(["sh", "-c", APT_STALE], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=30)
    apt["restart"] = restart_need(r.stdout, apt["kernel"])


def read_updates():
    l = as_root("get", f"/nodes/{NODE}/apt/update") or []
    more = apt_details(l)
    apt["list"] = sorted(({"name": x["Package"], "title": x.get("Title") or "", "text": x.get("Description") or "", "old": x.get("OldVersion"), "new": x["Version"],
                           "origin": x.get("Origin") or "", "section": x.get("Section") or "", **more.get(x["Package"], {})} for x in l), key=lambda x: (not x["old"], x["name"]))
    read_restart()
    poke.set()


def search_updates():
    """apt update e a lista nova. Só lê os repositórios; não instala nada."""
    apt["busy"] = True
    try:
        r = subprocess.run(["env", "LC_ALL=C.UTF-8", "apt-get", "update", "-q", "-o", "APT::Update::Error-Mode=any", "-o", "DPkg::Lock::Timeout=60"],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=600)
        bad = [x for x in r.stderr.splitlines() if x.startswith("E:")]
        apt["error"] = " ".join(bad or [r.stderr.strip()])[:400] or str(r.returncode) if r.returncode else None
        if not r.returncode:
            APT_STAMP.touch()
        read_updates()
    except Exception as e:
        apt["error"] = str((getattr(e, "out", None) or {}).get("detail") or e or type(e).__name__)[:400]
    finally:
        apt["busy"] = False
        poke.set()


def apt_stamp(*paths):
    out = []
    for p in paths:
        try:
            out.append(os.stat(p).st_mtime)
        except OSError:
            out.append(None)
    return out


def poll_updates():
    tried, seen, looked = 0, None, 0
    while True:
        try:
            read_apt_job()
            done = apt_stamp(APT_STAMP)[0] or 0
            apt["checked"] = round(done) or None
            asked = apt_poke.is_set()
            apt_poke.clear()
            # deu errado: tenta de novo em 1 h
            if not (apt["job"] or {}).get("on") and (asked or time.time() - max(done, tried + 3600 - APT_EVERY) > APT_EVERY):
                tried = time.time()
                search_updates()
                apt["checked"] = round(apt_stamp(APT_STAMP)[0] or 0) or None
                seen = apt_stamp("/var/lib/dpkg/status", "/var/cache/apt/pkgcache.bin")
            elif not (apt["job"] or {}).get("on") and seen != (now := apt_stamp("/var/lib/dpkg/status", "/var/cache/apt/pkgcache.bin")):   # alguém instalou por fora
                seen, looked = now, time.time()
                read_updates()
            elif watching() and time.time() - looked > 900:   # um serviço reiniciado à mão já usa os arquivos novos
                looked = time.time()
                read_restart()
        except Exception as e:
            print("atualizações:", repr(e), file=sys.stderr, flush=True)
        apt_poke.wait(3 if (apt["job"] or {}).get("on") else 30)


def apt_cmd(name):
    return ["install", "--only-upgrade", name] if name else ["full-upgrade"]


def apt_plan(name=None):
    """O que o apt faria, sem fazer: o que entra e o que sai."""
    if name is not None and not any(x["name"] == name and x["old"] for x in apt["list"]):
        raise Refuse("aptgone")
    r = subprocess.run(["env", "LC_ALL=C.UTF-8", "apt-get", "-s", "-o", "Debug::NoLocking=1", *apt_cmd(name)], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=60)
    if r.returncode:
        raise Refuse("aptfail", detail=(r.stderr.strip() or r.stdout.strip())[-300:])
    inst = [{"name": n.split(":")[0], "old": old or None, "new": new} for n, old, new in re.findall(r"^Inst (\S+)(?: \[([^\]]+)\])? \((\S+)", r.stdout, re.M)]
    gone = [n.split(":")[0] for n in re.findall(r"^Remv (\S+)", r.stdout, re.M)]
    if APT_CORE & set(gone):
        raise Refuse("aptcore", names=", ".join(sorted(APT_CORE & set(gone))))
    if not inst and not gone:
        raise Refuse("aptgone")
    return {"install": inst, "remove": gone}


def read_apt_job():
    """O andamento da instalação. Ela roda numa unidade própria: continua mesmo se o painel reiniciar."""
    job = apt["job"]
    if job is None and APT_LOG.exists() and unit_on(APT_UNIT):   # o painel reiniciou no meio
        job = apt["job"] = {"on": True, "name": None, "start": round(APT_LOG.stat().st_ctime), "end": None, "code": None}
    if not job or not job["on"]:
        return
    if APT_DONE.exists() or not unit_on(APT_UNIT):
        time.sleep(.5)
        try:
            code = int(APT_DONE.read_text())
        except (OSError, ValueError):
            code = -1   # parou sem terminar
        job.update(code=code, end=round(time.time()), on=False)
        print(f"atualizações: instalação de {job['name'] or 'tudo'} terminou com {code}", flush=True)
        poke.set()


def unit_on(unit):
    return subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=10).stdout.strip() in ("active", "activating", "deactivating")


def apt_install(name, plan):
    """Instala uma ou todas. `plan` é o que a pessoa viu e aceitou: se mudou desde então, não instala."""
    with apt_lock:
        if apt["busy"] or (apt["job"] or {}).get("on") or unit_on(APT_UNIT):
            raise Refuse("aptbusy")
        now = apt_plan(name)
        if now != plan:
            raise Refuse("aptchanged")
        APT_DONE.unlink(missing_ok=True)
        write_private(APT_LOG, "")
        r = subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=" + APT_UNIT, "--description=Painel: apt", "sh", "-c",
                            'log=$1 fim=$2; shift 2; "$@" >"$log" 2>&1; echo $? >"$fim"', "sh", str(APT_LOG), str(APT_DONE), *APT_RUN, *apt_cmd(name)],
                           capture_output=True, text=True, timeout=30)
        if r.returncode:
            raise Refuse("aptfail", detail=r.stderr.strip()[:300])
        apt["job"] = {"on": True, "name": name, "start": round(time.time()), "end": None, "code": None}
    apt_poke.set()
    poke.set()


def apt_page(user, i=0):
    if i:
        require(user, "inside")
        return guest_apt_page(i)
    require(user, "updates")
    try:
        text = APT_LOG.read_text(errors="replace")[-6000:] if apt["job"] else ""
    except OSError:
        text = ""
    return {**apt, "log": text, "can": may(user)["upgrade"], "every": APT_EVERY // 3600}


def apt_action(path, d, user):
    name, i = d.get("name"), d.get("id") or 0
    if name is not None and not isinstance(name, str) or type(i) is not int:
        raise Refuse("invalid")
    if i:   # dentro de uma máquina, é o mesmo que abrir um terminal nela
        require(user, "inside")
        return guest_apt_action(path, d, i)
    require(user, "updates")
    if path.endswith("/buscar"):
        if apt["busy"] or (apt["job"] or {}).get("on"):
            raise Refuse("aptbusy")
        apt["busy"] = True
        apt_poke.set()
        return {"ok": True}
    if path.endswith("/novidades"):
        x = next((x for x in apt["list"] if x["name"] == name), None)
        if not x:
            raise Refuse("aptgone")
        return {"text": (as_root("get", f"/nodes/{NODE}/apt/changelog", name=name, version=x["new"]) or "")[:20000]}
    require(user, "upgrade")
    if path.endswith("/reiniciar"):
        raise Refuse("invalid")
    if path.endswith("/plano"):
        return apt_plan(name)
    apt_install(name, d.get("plan"))
    return {"ok": True}


# ---------- atualizações dos pacotes de cada máquina que usa o apt: CT, VM com o agente ou máquina remota ----------
GAPT_FILE = DATA / "apt-maquinas.json"   # quando foi a última busca de cada máquina
GAPT_REREAD = 900             # com a página aberta, relê a lista: outra pessoa ou rotina pode ter instalado
gapt = {}                     # id -> os mesmos campos de `apt`, só das máquinas que têm o apt
gapt_log, gapt_next, gapt_watch = {}, {}, set()
gapt_poke = threading.Event()
try:
    gapt_checked = {int(k): v for k, v in json.loads(GAPT_FILE.read_text()).items()}
except (OSError, ValueError):
    gapt_checked = {}
# vira root se puder; sem isso ainda dá para ler a lista
APT_ROOT = 's=$1; shift; if [ "$(id -u)" != 0 ] && sudo -n true 2>/dev/null; then exec sudo -n sh -c "$s" sh "$@"; fi; exec sh -c "$s" sh "$@"'
# $1 = search ou read, $2 = ct nos containers, que usam o kernel do host
APT_READ = r"""
command -v apt-get >/dev/null 2>&1 && [ -f /var/lib/dpkg/status ] || { echo NOAPT; exit 0; }
export LC_ALL=C.UTF-8
if [ "$1" = search ]; then
  if e=$(apt-get update -q -o APT::Update::Error-Mode=any -o DPkg::Lock::Timeout=60 2>&1 >/dev/null </dev/null); then echo SEARCHED
  else echo "ERR|$(printf '%s' "$e" | tr '\n' ' ' | tail -c 400)"; fi
fi
if ! s=$(apt-get -s -o Debug::NoLocking=1 full-upgrade 2>&1 </dev/null); then echo "ERR|$(printf '%s' "$s" | tr '\n' ' ' | tail -c 400)"; fi
printf '%s\n' "$s" | grep '^Inst '
for f in update-stamp update-success-stamp; do echo "STAMP|$(stat -c %Y /var/lib/apt/periodic/$f 2>/dev/null)"; done
r=$(uname -r)
if [ "$2" != ct ] && [ -e "/boot/vmlinuz-$r" ]; then
  k=$(ls /boot/vmlinuz-* | sed 's#.*/vmlinuz-##' | sort -V | tail -n 1); [ "$k" = "$r" ] || echo "KERNEL|$k"
fi
""" + APT_STALE + r"""
set -- $(printf '%s\n' "$s" | sed -nE 's/^Inst ([^ ]+)( \[[^]]*\])? \(([^ ]+) .*/\1=\3/p')
[ $# = 0 ] || { echo DETAILS; apt-cache show --no-all-versions "$@" 2>/dev/null | grep -E '^(Package|Size|Installed-Size|Section|Homepage|Description(-[a-z]+)?): |^ |^$'; }
exit 0
"""
APT_SIM = 'export LC_ALL=C.UTF-8; if [ -n "$1" ]; then exec apt-get -s -o Debug::NoLocking=1 install --only-upgrade "$1"; fi; exec apt-get -s -o Debug::NoLocking=1 full-upgrade'
APT_NEWS = 'export LC_ALL=C.UTF-8 PAGER=cat; apt-get -qq changelog "$1=$2" 2>/dev/null </dev/null | head -c 20000'
# a instalação roda solta dentro da máquina: continua se o painel reiniciar ou a conexão cair
APT_START = r"""
d=/run/proxmox-dashboard-apt
if [ -f $d/pid ] && [ ! -f $d/end ] && kill -0 "$(cat $d/pid)" 2>/dev/null; then echo BUSY; exit 0; fi
umask 077; rm -rf $d; mkdir $d || exit 1
date +%s >$d/start; printf '%s' "$1" >$d/name; : >$d/log
cat >$d/run <<'END'
d=/run/proxmox-dashboard-apt; echo $$ >$d/pid; n=$(cat $d/name)
export DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none NEEDRESTART_MODE=l LC_ALL=C.UTF-8
set -- -y -q -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold
if [ -n "$n" ]; then set -- "$@" install --only-upgrade "$n"; else set -- "$@" full-upgrade; fi
apt-get "$@" >$d/log 2>&1 </dev/null
echo $? >$d/end
END
if [ -d /run/systemd/system ] && command -v systemd-run >/dev/null 2>&1; then
  systemd-run --quiet --collect --unit=proxmox-dashboard-apt --description="Dashboard: apt" sh $d/run || exit 1
else setsid sh $d/run >/dev/null 2>&1 </dev/null & fi
i=0; while [ ! -f $d/pid ] && [ $i -lt 50 ]; do sleep .1; i=$((i+1)); done
[ -f $d/pid ] && echo STARTED
"""
APT_JOB = r"""
d=/run/proxmox-dashboard-apt; [ -f $d/pid ] || { echo NONE; exit 0; }
on=; kill -0 "$(cat $d/pid)" 2>/dev/null && on=1
echo "J|$(cat $d/start)|$on|$(cat $d/end 2>/dev/null)|$(cat $d/name)"; tail -c 6000 $d/log
"""


# responde antes de cair; quem não é root (nem tem sudo) recebe o erro
APT_REBOOT = '[ "$(id -u)" = 0 ] || { echo root >&2; exit 1; }; setsid sh -c "sleep 2; systemctl reboot || reboot" >/dev/null 2>&1 </dev/null &'


def in_apt(i, script, *args, timeout=60):
    return run(i, "sh", "-c", APT_ROOT, "sh", script, *args, timeout=timeout)


def parse_inst(text):
    """As linhas `Inst nome [antiga] (nova Origem:versão/ramo [arq])` do apt-get -s."""
    return [{"name": n.split(":")[0], "old": old or None, "new": new, "origin": o.strip()} for n, old, new, o in re.findall(r"^Inst (\S+)(?: \[([^\]]+)\])? \((\S+) ?([^:)\[]*)", text, re.M)]


def parse_updates(text):
    head, _, tail = text.partition("\nDETAILS\n")
    more = {}
    for block in tail.split("\n\n"):
        f = dict(re.findall(r"^(Package|Size|Installed-Size|Section|Homepage): (.+)$", block, re.M))
        d = re.search(r"^Description(?:-[a-z]+)?: (.*)((?:\n .*)*)", block, re.M)
        if f.get("Package"):
            more[f["Package"]] = {"title": d[1] if d else "", "text": " ".join(x.strip() for x in d[2].splitlines() if x.strip() != ".").strip()[:600] if d else "", "section": f.get("Section", ""),
                                  "size": int(f.get("Size") or 0), "disk": int(f.get("Installed-Size") or 0) * 1024, "url": f["Homepage"] if re.match(r"https?://", f.get("Homepage", "")) else None}
    l = [{"title": "", "text": "", "section": "", **x, **more.get(x["name"], {})} for x in parse_inst(head)]
    err = re.findall(r"^ERR\|(.*)$", head, re.M)
    kernel = re.search(r"^KERNEL\|(\S+)$", head, re.M)
    return {"list": sorted(l, key=lambda x: (not x["old"], x["name"])), "error": err[0].strip() or "?" if err else None, "kernel": kernel[1] if kernel else None, "restart": restart_need(head, kernel),
            "searched": bool(re.search("^SEARCHED$", head, re.M)), "stamp": max([int(x) for x in re.findall(r"^STAMP\|(\d+)$", head, re.M)], default=0)}


def apt_machines():
    """As máquinas que dá para ler agora: ligadas e sem trava."""
    with lock:
        l = [g["id"] for g in state["guests"] if g["status"] == "running" and not g.get("paused") and not g.get("lock")]
    return l + [i for i in list(servers) if server_info.get(i, {}).get("status") != "offline"]


def scan_guest(i, search):
    """Lê a lista de uma máquina; com `search`, faz antes o apt update. Não instala nada."""
    a = gapt.get(i)
    if a and search:
        a["busy"] = True
    ct = i < EXT and not is_vm(i)
    try:
        r = in_apt(i, APT_READ, "search" if search else "read", "ct" if ct else "", timeout=300 if search else 60)
        if r.returncode or r.stdout.startswith("NOAPT"):
            if r.stdout.startswith("NOAPT") or not a:   # sem apt (ou sem agente): tenta de novo só bem depois
                gapt.pop(i, None)
                gapt_next[i] = time.time() + APT_EVERY
                return
            raise RuntimeError(r.stderr.strip()[:300] or str(r.returncode))
        x = parse_updates("\n" + r.stdout)
        a = gapt.setdefault(i, {"list": [], "checked": None, "busy": False, "error": None, "job": None, "kernel": None, "restart": None})
        if x["searched"]:
            gapt_checked[i] = round(time.time())
        gapt_checked[i] = max(gapt_checked.get(i, 0), x["stamp"])
        if search or x["error"] or not a["error"]:   # uma releitura boa não apaga a falha da última busca
            a["error"] = x["error"]
        a.update(list=x["list"], kernel=x["kernel"], restart=x["restart"], checked=gapt_checked[i] or None)
        if x["searched"]:
            with lock:
                write_private(GAPT_FILE, {k: v for k, v in gapt_checked.items() if v})
    except Exception as e:
        if a:
            a["error"] = str(e.out.get("detail") or e.out["error"] if isinstance(e, Refuse) else "timeout" if isinstance(e, subprocess.TimeoutExpired) else e or type(e).__name__)[:400]
    finally:
        if a:
            a["busy"] = False
    # busca que falhou: tenta de novo em 1 h
    gapt_next[i] = time.time() + (3600 if a and a["error"] else GAPT_REREAD)


def read_guest_job(i):
    """O andamento dentro da máquina, ou None se não há instalação nossa lá."""
    r = in_apt(i, APT_JOB, timeout=20)
    if r.returncode:
        raise RuntimeError(r.stderr.strip()[:200])
    m = re.match(r"J\|(\d+)\|(1?)\|(\d*)\|(.*)\n?", r.stdout)
    if not m:
        return None
    gapt_log[i] = r.stdout[m.end():]
    return {"on": not m[3] and bool(m[2]), "name": m[4] or None, "start": int(m[1]), "code": int(m[3]) if m[3] else -1}


def follow_guest_job(i):
    lost = 0
    while True:
        time.sleep(3)
        try:
            j, lost = read_guest_job(i), 0
        except Exception:   # a rede ou o próprio SSH podem estar sendo atualizados
            lost += 1
            if lost < 60 and (i in servers or any(g["id"] == i for g in state["guests"])):
                continue
            j = None
        if j and j["on"]:
            continue
        code = j["code"] if j else -1
        a = gapt.get(i)
        if a and a["job"]:
            scan_guest(i, False)
            a["job"] = {**a["job"], "on": False, "code": code, "end": round(time.time())}
        give_back(i)
        gapt_watch.discard(i)
        print(f"atualizações: instalação na máquina {i} terminou com {code}", flush=True)
        poke.set()
        return


def follow(i):
    if i not in gapt_watch:
        gapt_watch.add(i)
        threading.Thread(target=follow_guest_job, args=(i,), daemon=True).start()


def poll_guest_updates():
    """Uma máquina por vez, para não pesar. A busca é de 6 em 6 horas; a releitura, só com a página aberta."""
    known, ups, seen_boot = set(), {}, set()
    while True:
        gapt_poke.clear()
        try:
            ids = apt_machines()
            for i, up in [(g["id"], g.get("uptime")) for g in state["guests"]] + [(k, v.get("uptime")) for k, v in list(server_info.items())]:
                if up and up < ups.get(i, 0):   # reiniciou: relê já
                    gapt_next[i] = 0
                    if gapt.get(i):
                        gapt[i]["restart"] = gapt[i]["kernel"] = None
                    seen_boot.add(i)
                if up:
                    ups[i] = up
            for i in ids:
                a, now = gapt.get(i), time.time()
                if gapt_next.get(i, 0) > now or i in gapt_watch or a and a["busy"]:
                    continue
                search = now - gapt_checked.get(i, 0) > APT_EVERY
                if i in known and not search and not watching() and i not in seen_boot:
                    continue
                scan_guest(i, search)
                seen_boot.discard(i)
                if i in gapt and i not in known:   # o painel pode ter reiniciado no meio de uma instalação
                    j = read_guest_job(i)
                    if j and j["on"]:
                        gapt[i]["job"] = {**j, "end": None, "code": None}
                        follow(i)
                known.add(i)
            with apt_lock:   # o painel reiniciou no meio, e a instalação já acabou
                for i in [i for i, x in room.items() if i not in gapt_watch and (i in known or time.time() - x["time"] > 7200)]:
                    give_back(i)
            alive = {g["id"] for g in state["guests"]} | set(servers)
            for i in (set(gapt) | set(gapt_next)) - alive if state["guests"] else ():
                for d in (gapt, gapt_next, gapt_log, gapt_checked):
                    d.pop(i, None)
                known.discard(i)
        except Exception as e:
            print("atualizações das máquinas:", repr(e), file=sys.stderr, flush=True)
        gapt_poke.wait(30)


def guest_updates(i):
    a = gapt.get(i)
    return a and {"n": len(a["list"]), "checked": a["checked"], "error": bool(a["error"]), "job": a["job"], "restart": bool(a["restart"])}


def guest_apt(i):
    if i not in gapt or i not in apt_machines():
        g = next((g for g in state["guests"] if g["id"] == i), None)
        if g and g.get("lock"):
            raise Refuse("locked", lock=g["lock"])
        raise Refuse("noapt")
    return gapt[i]


def guest_apt_page(i):
    a = gapt.get(i)
    if not a:
        raise Refuse("noapt")
    if i not in gapt_watch and not a["busy"] and gapt_next.get(i, 0) - time.time() < GAPT_REREAD - 60:   # lista com mais de 1 min: relê
        gapt_next[i] = 0
        gapt_poke.set()
    return {**a, "log": gapt_log.get(i, "") if a["job"] else "", "can": True, "every": APT_EVERY // 3600}


# RAM que um CT precisa ter livre para atualizar. Se faltar, o limite dele sobe só durante a instalação, direto no cgroup:
# a configuração não muda, e um reinício do CT já traz o limite de sempre. 0 desliga. VM e máquina remota não têm como receber.
UPDATES_FILE = SETTINGS / "atualizacoes.json"
ROOM_FILE = DATA / "apt-folga.json"   # {id: {"max", "high", "raised", "time"}}: para devolver mesmo se o painel reiniciar
HOST_SPARE = 1 << 30                  # o host nunca fica com menos que isto por causa da folga


def clean_updates(d, code="invalid"):
    if not isinstance(d, dict) or type(d.get("free")) is not int or not 0 <= d["free"] <= 8192:
        raise Refuse(code)
    return {"free": d["free"]}


try:
    updates_set = clean_updates(json.loads(UPDATES_FILE.read_text()))
except FileNotFoundError:
    updates_set = {"free": 512}
try:
    room = {int(k): v for k, v in json.loads(ROOM_FILE.read_text()).items()}
except (OSError, ValueError, AttributeError):
    room = {}


def save_updates(d):
    global updates_set
    new = clean_updates(d)
    with lock:
        write_private(UPDATES_FILE, new)
        updates_set = new
    poke.set()
    return new


def ct_group(i):
    return Path(f"/sys/fs/cgroup/lxc/{i}")


def host_free():
    return int(re.search(r"^MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text(), re.M)[1]) << 10


def make_room(i):
    need, d = updates_set["free"] << 20, ct_group(i)
    used = ct_memory(i)[0] if need and i < EXT and not is_vm(i) else None
    if used is None or i in room:
        return
    try:
        top, high = (d / "memory.max").read_text().strip(), (d / "memory.high").read_text().strip()
    except OSError:   # sem esse controle neste host: atualiza com a RAM que tem
        return
    want = (used + need + 4095) // 4096 * 4096
    if top == "max" or int(top) >= want:
        return
    if host_free() - (want - int(top)) < HOST_SPARE:
        raise Refuse("aptram", need=updates_set["free"])
    room[i] = {"max": top, "high": high, "raised": str(want), "time": time.time()}
    write_private(ROOM_FILE, {str(k): v for k, v in room.items()})
    (d / "memory.max").write_text(str(want))
    (d / "memory.high").write_text("max")
    print(f"atualizações: máquina {i} com {want >> 20} MB durante a instalação (antes {int(top) >> 20})", flush=True)


def give_back(i):
    x, d = room.get(i), ct_group(i)
    if not x:
        return
    try:
        if (d / "memory.max").read_text().strip() == x["raised"]:   # outro valor: reiniciou, ou alguém mudou a RAM no meio
            over = int((d / "memory.current").read_text()) - int(x["max"]) * 8 // 10
            if over > 0:
                try:   # antes sai o cache de arquivos, para o limite menor não matar programa nenhum
                    (d / "memory.reclaim").write_text(f"{over} swappiness=0")
                except OSError:
                    pass
            (d / "memory.high").write_text(x["high"])
            (d / "memory.max").write_text(x["max"])
            print(f"atualizações: máquina {i} de volta a {int(x['max']) >> 20} MB", flush=True)
    except FileNotFoundError:   # desligada: liga com o limite da configuração
        pass
    except OSError as e:
        print(f"atualizações: limite da máquina {i} não voltou: {e!r}", file=sys.stderr, flush=True)
        return
    room.pop(i, None)
    write_private(ROOM_FILE, {str(k): v for k, v in room.items()})


def guest_apt_plan(i, name=None):
    a = guest_apt(i)
    if name is not None and not any(x["name"] == name and x["old"] for x in a["list"]):
        raise Refuse("aptgone")
    r = in_apt(i, APT_SIM, name or "")
    if r.returncode:
        raise Refuse("aptfail", detail=(r.stderr.strip() or r.stdout.strip())[-300:])
    inst = [{k: x[k] for k in ("name", "old", "new")} for x in parse_inst(r.stdout)]
    gone = [n.split(":")[0] for n in re.findall(r"^Remv (\S+)", r.stdout, re.M)]
    if not inst and not gone:
        raise Refuse("aptgone")
    return {"install": inst, "remove": gone}


def guest_apt_action(path, d, i):
    name, a = d.get("name"), guest_apt(i)
    if path.endswith("/novidades"):
        x = next((x for x in a["list"] if x["name"] == name), None)
        if not x:
            raise Refuse("aptgone")
        return {"text": in_apt(i, APT_NEWS, name, x["new"], timeout=45).stdout[:20000]}
    if path.endswith("/plano"):
        return guest_apt_plan(i, name)
    if path.endswith("/reiniciar"):   # só as máquinas remotas: as do Proxmox já têm o botão delas
        if i not in servers:
            raise Refuse("invalid")
        if (a["job"] or {}).get("on"):
            raise Refuse("aptbusy")
        r = in_apt(i, APT_REBOOT, timeout=20)
        if r.returncode:
            raise Refuse("aptfail", detail=r.stderr.strip()[:300] or str(r.returncode))
        return {"ok": True}
    with apt_lock:
        if a["busy"] or (a["job"] or {}).get("on"):
            raise Refuse("aptbusy")
        if path.endswith("/buscar"):
            a["busy"] = True
            threading.Thread(target=scan_guest, args=(i, True), daemon=True).start()
            return {"ok": True}
        if guest_apt_plan(i, name) != d.get("plan"):
            raise Refuse("aptchanged")
        make_room(i)
        try:
            r = in_apt(i, APT_START, name or "")
            if "BUSY" in r.stdout:
                raise Refuse("aptbusy")
            if r.returncode or "STARTED" not in r.stdout:
                raise Refuse("aptfail", detail=r.stderr.strip()[:300] or str(r.returncode))
        except Refuse:
            give_back(i)
            raise
        gapt_log[i] = ""
        a["job"] = {"on": True, "name": name, "start": round(time.time()), "end": None, "code": None}
        follow(i)
    poke.set()
    return {"ok": True}


def container_action(vmid, name, action):
    info = inner.get(vmid, {})
    if not NAME_RE.match(name) or name not in {i["name"] for i in info.get("items", []) if i["kind"] == "docker"}:
        raise Refuse("nocontainer")
    r = run(vmid, "docker", action, name, timeout=150)
    if r.returncode:
        if GONE_RE.search(r.stderr):
            inspect(vmid)
            raise Refuse("vanished", name=name)
        raise Refuse("docker", detail=(r.stderr.strip() or str(r.returncode))[:300])
    inspect(vmid)


def service_action(vmid, name, action):
    """Serviço de um CT ou de uma máquina remota, entre os que o cartão mostra ou que estão numa stack."""
    known = {i["name"] for i in inner.get(vmid, {}).get("items", []) if i["kind"] == "service"} | {
        i["name"] for s in stacks for i in s["items"] if i["kind"] == "service" and i["vmid"] == vmid}
    if vmid not in inner or not UNIT_RE.fullmatch(name) or name not in known:
        raise Refuse("noservice")
    r = run(vmid, *service_cmd(vmid, action, name), timeout=150)
    if r.returncode:
        inspect(vmid)
        if GONE_RE.search(r.stderr):
            raise Refuse("vanished", name=name)
        raise Refuse("item", detail=(r.stderr.strip() or str(r.returncode))[:300])
    remember_stopped(vmid, **({"add": [name]} if action == "stop" else {"drop": [name]}))
    inspect(vmid)


LOG_MAX, LOG_BYTES = 16000, 2000000   # o que uma leitura pode trazer
# $1 = docker ou service; $2 = nome; $3 = quantas linhas do fim; $4 = limite em bytes
READ_LOG = r"""
cut() { tail -c "$4" | tail -n "$3" | tr '\r' '\036'; }   # o Python trocaria \r por quebra de linha
if [ "$1" = docker ]; then docker logs --timestamps --tail "$3" "$2" 2>&1 | cut "$@"; exit; fi
if command -v journalctl >/dev/null 2>&1; then
  j="journalctl -u $2.service -n $3 -o short-unix --no-pager -q"
  if [ "$(id -u)" != 0 ] && sudo -n true 2>/dev/null; then j="sudo -n $j"; fi
  $j 2>&1 | cut "$@"; exit
fi
command -v launchctl >/dev/null 2>&1 || { echo NOLOG; exit; }
f=$(launchctl print "gui/$(id -u)/$2" 2>/dev/null | sed -n 's/^[[:space:]]*std\(out\|err\) path = //p' | sort -u)
[ -n "$f" ] || for p in "$HOME/Library/LaunchAgents/$2.plist" "/Library/LaunchAgents/$2.plist"; do
  [ -f "$p" ] && f=$(for k in StandardOutPath StandardErrorPath; do plutil -extract $k raw "$p" 2>/dev/null; done | grep '^/' | sort -u) && break; done
n=0
while IFS= read -r p; do [ -f "$p" ] && { n=1; cut "$@" < "$p"; }; done <<EOF
$f
EOF
[ $n = 1 ] || echo NOLOG
"""
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])|[\x00-\x08\x0b-\x1f\x7f]")


def log_line(kind, l):
    """[hora em segundos ou None, texto]"""
    t = None
    if kind == "docker":
        m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z ?(.*)", l)
        if m:
            t, l = calendar.timegm(time.strptime(m[1], "%Y-%m-%dT%H:%M:%S")) + float(m[2] or 0), m[3]
    else:
        m = re.match(r"(\d{9,11}\.\d+) \S+ (.*)", l)   # journalctl -o short-unix: hora, máquina, texto
        if m:
            t, l = float(m[1]), m[2]
    l = l.rstrip("\x1e").rsplit("\x1e", 1)[-1]   # barra de progresso: vale só o último estado
    return [t, ANSI.sub("", l)[:4000]]


def read_log(vmid, kind, name, n):
    """As últimas `n` linhas de um container ou serviço que o painel conhece."""
    known = {i["name"] for i in inner.get(vmid, {}).get("items", []) if i["kind"] == kind} | {
        i["name"] for s in stacks for i in s["items"] if i["kind"] == kind and i["vmid"] == vmid}
    if vmid not in inner or name not in known or not (NAME_RE if kind == "docker" else UNIT_RE).fullmatch(name):
        raise Refuse("nocontainer" if kind == "docker" else "noservice")
    n = min(max(n, 1), LOG_MAX)
    r = run(vmid, "sh", "-c", READ_LOG, "sh", kind, name, str(n), str(LOG_BYTES), timeout=25)
    if r.stdout.strip() == "NOLOG":
        raise Refuse("nolog")
    if r.returncode:
        raise Refuse("item", detail=(r.stderr.strip() or str(r.returncode))[:300])
    raw = r.stdout.split("\n")
    if raw and not raw[-1]:
        raw.pop()
    lines = [log_line(kind, l) for l in raw]
    if kind == "docker":   # saída normal e de erro chegam juntas, nem sempre na ordem
        last = 0
        for x in lines:
            last = x[0] or last
            x.append(last)
        lines = [x[:2] for x in sorted(lines, key=lambda x: x[2])]
    return {"lines": lines, "more": len(raw) >= n and n < LOG_MAX and len(r.stdout.encode()) < LOG_BYTES * .95}


# $1 = arquivo; $2 = limite em bytes. Se ele não está na máquina, procura nos containers que têm um volume nesse
# caminho: gerenciadores como o Portainer guardam o Compose dentro do próprio volume.
READ_COMPOSE = r"""
if [ -f "$1" ]; then
  if [ -r "$1" ]; then head -c "$2" "$1"; else sudo -n head -c "$2" "$1"; fi; exit
fi
docker ps -aq | while read -r c; do
  docker inspect -f '{{range .Mounts}}{{println .Destination}}{{end}}' "$c" | while IFS= read -r d; do
    case "$d" in ""|/) continue;; esac
    case "$1" in "$d"/*) docker cp -L "$c:$1" - 2>/dev/null | tar -xOf - 2>/dev/null | head -c "$2";; esac
  done
done | head -c "$2"
"""
COMPOSE_BYTES = 500000


def read_compose(vmid, name):
    """Os arquivos do Compose de um projeto, no caminho que o próprio Docker guarda nos containers dele."""
    if not NAME_RE.fullmatch(name) or name not in {i.get("group") for i in inner.get(vmid, {}).get("items", []) if i["kind"] == "docker"}:
        raise Refuse("noproject")
    r = run(vmid, "docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={name}", "--format",
            '{{.Label "com.docker.compose.project.working_dir"}}|{{.Label "com.docker.compose.project.config_files"}}')
    if r.returncode:
        raise Refuse("docker", detail=(r.stderr.strip() or "?")[:300])
    paths = []
    for l in r.stdout.splitlines():
        base, _, files = l.partition("|")
        for f in files.split(","):
            f = os.path.normpath(os.path.join(base or "/", f.strip())) if f.strip() else ""
            if f.startswith("/") and f.lower().endswith((".yml", ".yaml")) and f not in paths:
                paths.append(f)
    out = []
    for f in paths[:10]:
        text = run(vmid, "sh", "-c", READ_COMPOSE, "sh", f, str(COMPOSE_BYTES)).stdout
        if text.strip():
            out.append({"path": f, "text": text})
    if not out:
        raise Refuse("nocompose", path=", ".join(paths) or "?")
    return {"files": out, "missing": [f for f in paths if f not in {x["path"] for x in out}]}


def project_action(vmid, name, action):
    """Projeto do Compose inteiro. Reiniciar só mexe nos que estão ligados: os parados continuam parados."""
    if not NAME_RE.match(name) or name not in {i["group"] for i in inner.get(vmid, {}).get("items", []) if i["kind"] == "docker"}:
        raise Refuse("noproject")
    r = run(vmid, "docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={name}",
            "--format", '{{.Names}}|{{.State}}|{{.Label "com.docker.compose.service"}}')
    rows = [l.split("|", 2) for l in r.stdout.splitlines() if l.count("|") == 2]
    if r.returncode or not rows:
        raise Refuse("docker", detail=(r.stderr.strip() or "?")[:300])
    live = [x for x in rows if x[1] in ("running", "restarting", "paused")]
    todo = [x for x in rows if x not in live] if action == "start" else live
    if not todo:
        raise Refuse("projrunning" if action == "start" else "projstopped")
    gap = gap_of(vmid, "up" if action == "start" else "down")
    if gap and action != "restart" and len(todo) > 1:   # um por vez, com a pausa do perfil padrão
        names = {x[0] for x in todo}
        l = ranked([i for i in inner[vmid]["items"] if i["kind"] == "docker" and i["name"] in names])
        try:
            for n, i in enumerate(l if action == "start" else l[::-1]):
                time.sleep(gap if n else 0)
                r = run(vmid, "docker", action, i["name"], timeout=150)
                if r.returncode and not GONE_RE.search(r.stderr):
                    raise Refuse("docker", detail=((r.stderr.strip().splitlines() or [str(r.returncode)])[-1])[:300])
        finally:
            inspect(vmid)
        return
    if run(vmid, "docker", "compose", "version").returncode == 0:   # o Compose respeita a ordem de dependência
        cmd = ["docker", "compose", "-p", name, action, *(sorted({x[2] for x in todo}) if action == "restart" else [])]
    else:
        cmd = ["docker", action, *(x[0] for x in todo)]
    try:
        r = run(vmid, *cmd, timeout=300)
        if r.returncode:
            raise Refuse("docker", detail=((r.stderr.strip().splitlines() or [str(r.returncode)])[-1])[:300])
    finally:
        inspect(vmid)


def lang_text(code):
    """Textos de um idioma. `_base` aponta o idioma de onde vem o que o arquivo não traz (es-MX, de es-ES); no fim, o inglês."""
    d = json.loads((LANG / f"{code}.json").read_text())
    base = d.get("_base") or DEFAULT_LANG
    return {**(lang_text(base) if base != code else {}), **d}


class H(BaseHTTPRequestHandler):
    server_version, sys_version, timeout = "painel", "", 30

    def log_message(self, *a):
        pass

    def cookie_value(self, name):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return ""

    def session(self):
        key = sid(self.cookie_value(COOKIE))
        s = sessions.get(key)
        return (key, s["user"]) if s and s["exp"] > time.time() and can_manage(s["user"]) else (None, None)

    def set_cookie(self, name, value, age):
        self.cookies = getattr(self, "cookies", []) + [f"{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={age}"]

    def enter(self, user, how):
        ok = can_manage(user)
        print(f"login usuario={user!r} por={how} ip={self.client_address[0]} resultado={'ok' if ok else 'sem permissao'}", flush=True)
        if not ok:
            raise Refuse("noperm", user=user)
        with auth_lock:
            self.set_cookie(COOKIE, new_session(user), DAYS * 86400)

    def redirect(self, url):
        self.location = url
        self.send(302, b"")

    def openid_start(self):
        """Manda o navegador ao provedor do realm escolhido; o estado fica num cookie para amarrar a volta a este navegador."""
        realm = parse_qs(urlsplit(self.path).query).get("realm", [""])[0]
        try:
            if realm not in {r["id"] for r in realms() if r["web"]}:
                return self.redirect("/?erro=realm")
            url = pve("POST", "/access/openid/auth-url", {"realm": realm, "redirect-url": CALLBACK}, token=False)
        except (PveError, OSError, Refuse):
            return self.redirect("/?erro=openid")
        self.set_cookie(STATE_COOKIE, sid(parse_qs(urlsplit(url).query)["state"][0]), 600)
        self.redirect(url)

    def openid_back(self):
        q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
        expected = self.cookie_value(STATE_COOKIE)
        self.set_cookie(STATE_COOKIE, "", 0)
        try:
            if not expected or not q.get("code") or not hmac.compare_digest(sid(q.get("state", "")), expected):
                raise Refuse("openid")
            self.enter(login_openid(q["code"], q["state"]), "openid")
        except Refuse as e:
            print(f"login por=openid ip={self.client_address[0]} resultado={e}", flush=True)
            return self.redirect("/?erro=" + str(e))
        except OSError:
            return self.redirect("/?erro=openid")
        self.redirect("/")

    def auth_post(self, d, key):
        """Entrar com usuário e senha, e sair."""
        if self.path == "/api/sair":
            with auth_lock:
                sessions.pop(key, None)
                save_sessions()
            self.set_cookie(COOKIE, "", 0)
            return 200, {"ok": True}
        name, pw, realm = d.get("user"), d.get("password"), d.get("realm")
        if not all(isinstance(x, str) for x in (name, pw, realm)) or not 0 < len(pw) <= 256:
            return 400, {"error": "invalid"}
        ip = self.client_address[0]
        try:
            with auth_lock:
                user = login_password(ip, name, pw, realm)
            self.enter(user, "senha")
        except Refuse as e:
            print(f"login por=senha ip={ip} resultado={e}", flush=True)
            return {"blocked": 429, "proxmox": 502}.get(str(e), 403), e.out
        return 200, {"ok": True}

    def send(self, code, body, ctype="application/json; charset=utf-8", cache="no-store"):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False).encode()
        zipped = len(body) > 1500 and not ctype.startswith("font/") and "gzip" in self.headers.get("Accept-Encoding", "")
        if zipped:
            body = gzip.compress(body, 5)
        self.send_response(code)
        if zipped:
            self.send_header("Content-Encoding", "gzip")
        for k, v in (("Content-Security-Policy", "frame-ancestors " + FRAMES),
                     ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "same-origin")):
            self.send_header(k, v)
        if getattr(self, "location", None):
            self.send_header("Location", self.location)
        for k, v in (("Content-Type", ctype), ("Content-Length", str(len(body))), ("Cache-Control", cache)):
            self.send_header(k, v)
        for c in getattr(self, "cookies", []):
            self.send_header("Set-Cookie", c)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def allowed(self):
        # só as redes liberadas e só pelo nome certo (barra DNS rebinding)
        ip = ipaddress.ip_address(self.client_address[0])
        ok = any(ip in n for n in NETS) and re.sub(r":\d+$", "", self.headers.get("Host", "").lower()) == HOST
        if not ok:
            self.close_connection = True
            self.send(403, {"error": "denied"})
        return ok

    def console(self, user):
        """Abre a console de uma máquina por WebSocket."""
        key = self.headers.get("Sec-WebSocket-Key", "")
        # um WebSocket não passa pelo CORS: a origem tem de ser o próprio painel
        if self.headers.get("Upgrade", "").lower() != "websocket" or not key or urlsplit(self.headers.get("Origin", "")).netloc != self.headers.get("Host"):
            return self.send(403, {"error": "denied"})
        if not user:
            return self.send(401, {"error": "session"})
        self.close_connection = True
        self.protocol_version = "HTTP/1.1"
        self.send_response(101)
        for k, v in (("Upgrade", "websocket"), ("Connection", "Upgrade"),
                     ("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode())):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.flush()
        ws = WebSocket(self.connection)
        q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
        num = {k: int(q[k]) if re.fullmatch(r"\d{1,10}", q.get(k, "")) else 0 for k in ("vmid", "cols", "rows")}
        i, how = num["vmid"], "recusada"
        busy = not console_slots.acquire(blocking=False)
        try:
            if busy:
                raise Refuse("conlimit", max=MAX_CONSOLES)
            cid = q.get("cid", "")
            cmd, way = console_open(i, cid, may(user)["shell"])
            print(f"console usuario={user!r} id={i} {way} ip={self.client_address[0]} aberta", flush=True)
            sess = self.session

            def still():
                """O login, a permissão e a conexão com que ela abriu ainda valem?"""
                c = console_info(i, may(user)["shell"])
                return sess()[1] == user and (c["direct"] if way == DIRECT else c["ready"] and (not cid or any(x["cid"] == cid for x in c["ssh"])))
            how = run_console(ws, cmd, num, still)
        except Refuse as e:
            ws.send(1, json.dumps(e.out, ensure_ascii=False).encode())
            ws.send(8, struct.pack(">H", 1000))
        except OSError as e:
            how = type(e).__name__
        finally:
            if not busy:
                console_slots.release()
            print(f"console usuario={user!r} id={num['vmid']} encerrada: {how}", flush=True)

    def do_GET(self):
        if not self.allowed():
            return
        path = self.path.split("?")[0]
        if path == "/entrar/openid":
            return self.openid_start()
        if path == OPENID_PATH:
            return self.openid_back()
        if path == "/api/realms":   # público, como na tela de login do Proxmox
            try:
                return self.send(200, realms())
            except Refuse as e:
                return self.send(502, e.out)
        logged = self.session()[1]
        if path == "/api/langs":
            return self.send(200, sorted(({"code": p.stem, "name": json.loads(p.read_text())["_name"]} for p in LANG.glob("*.json")), key=lambda l: l["name"]))
        if path.startswith("/api/lang/"):
            code = path[10:]
            if code not in {p.stem for p in LANG.glob("*.json")}:
                return self.send(404, {"error": "notfound"})
            d = lang_text(code)
            if logged:
                d.update(notes(code))
            else:   # o resto só depois do login
                d = {k: v for k, v in d.items() if k.startswith(("login.", "err.", "app."))}
            return self.send(200, d)
        if path == "/api/state":
            if not logged:
                return self.send(401, {"error": "session"})
            view()
            with lock:
                out = {**state, "reserved": dict(reserved)}
            with work_lock:
                out["work"] = list(work.values())
            shell = may(logged)["shell"]
            out["guests"] = [{**g, "backups": backup_count(g)} for g in out["guests"]]
            out["guests"] = [{**g, "inner": inner.get(g["id"]), "console": console_info(g["id"], shell), "slow": slow_info(g["id"]), "boxes": len(boxes.get(g["id"], [])), "updates": guest_updates(g["id"]), "sched": machine_info(g["id"])} for g in out["guests"] + server_cards()]
            out["pace"] = pace
            out["aptset"] = updates_set
            out["watch"] = watch
            out["drives"] = drives
            out["updates"] = {"n": len(apt["list"]), "checked": apt["checked"], "error": bool(apt["error"]), "job": apt["job"], "restart": bool(apt["restart"])}
            out["heat"] = heat if HEAT_PCT.exists() else None
            out["node"] = {**out["node"], "console": console_info(0, shell)}
            if out["node"].get("name"):
                out["node"].update(cpu_clock())
            if out["node"].get("name") and host_cpu["cpu"] is not None:
                out["node"]["cpu"] = host_cpu["cpu"]
            out["guests"].sort(key=lambda g: (g["status"] != "running", g["id"]))
            by_id = {g["id"]: g for g in out["guests"]}
            out["stacks"] = [{**s, "items": [item_status(i, by_id) for i in s["items"] if not is_gone(i["vmid"], i["kind"], i["name"])], "job": jobs.get(s["id"]), **({"next": next_rule(s, time.time())} if s.get("sched") else {})} for s in stacks]
            out["apps"] = [{**a, "item": item_status({"vmid": a["vmid"], "kind": "docker" if a["container"] else "service", "name": a["container"] or a["service"]}, by_id) if a["vmid"] else None} for a in apps["apps"]]
            out["appGroups"] = apps["groups"]
            return self.send(200, {**out, "user": logged, "can": may(logged), "net": list(history), "cpu": list(cpu_log), "now": time.time()})
        if path in ("/api/backup", "/api/backup/opcoes", "/api/backup/datas", "/api/backup/andamento"):
            if not logged:
                return self.send(401, {"error": "session"})
            q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
            try:
                if path == "/api/backup":
                    return self.send(200, {**backup_page(logged), "can": may(logged)})
                if path.endswith("/opcoes"):
                    return self.send(200, job_choices())
                if path.endswith("/datas"):
                    return self.send(200, next_dates(q.get("schedule")))
                upid = q.get("upid") or find_run(q.get("work"))
                return self.send(200, run_progress(upid, int(q["from"]) if q.get("from", "").isdigit() else 0) if upid else {"upid": None})
            except Refuse as e:
                return self.send(409, e.out)
            except (PveError, OSError, subprocess.TimeoutExpired) as e:
                return self.send(409, {"error": "proxmox", "detail": str(e)[:200]})
        if re.fullmatch(r"/api/rede/\d{1,5}", path):
            if not logged:
                return self.send(401, {"error": "session"})
            n = int(path.rsplit("/", 1)[1])
            if not SPANS.get(n):
                return self.send(404, {"error": "notfound"})
            try:
                return self.send(200, net_history(n))
            except (OSError, ValueError, KeyError, http.client.HTTPException) as e:
                print("rede:", repr(e), file=sys.stderr, flush=True)
                return self.send(502, {"error": "unknown"})
        if path == "/api/host/cpu":
            return self.send(200, {**host_cpu, **cpu_clock()}) if logged else self.send(401, {"error": "session"})
        if path == "/saude":
            ok = not state["error"] and time.time() - state["updated"] < 60
            return self.send(200 if ok else 503, {"ok": ok})
        if path == "/api/servidores":
            return self.send(200, {"key": public_key()}) if logged else self.send(401, {"error": "session"})
        if path == "/api/temas":
            return self.send(200, read_themes()) if logged else self.send(401, {"error": "session"})
        if path == "/api/preferencias":
            return self.send(200, read_prefs().get(logged) or {}) if logged else self.send(401, {"error": "session"})
        if path == "/api/ajustes":
            return self.send(200, {"themes": read_themes(), "services": chosen, "stacks": stacks, "apps": apps, "servers": list(servers.values()), "consoles": list(consoles.values()), "pace": pace, "watch": watch, "heat": heat, "updates": updates_set, "machines": {str(k): v for k, v in machines.items()}}) if logged else self.send(401, {"error": "session"})
        if re.fullmatch(r"/api/services/\d{1,10}", path):
            if not logged:
                return self.send(401, {"error": "session"})
            try:
                return self.send(200, all_services(int(path.rsplit("/", 1)[1])))
            except Refuse as e:
                return self.send(409, e.out)
            except subprocess.TimeoutExpired:
                return self.send(504, {"error": "innertimeout"})
        if re.fullmatch(r"/api/processos/\d{1,10}", path):
            if not logged:
                return self.send(401, {"error": "session"})
            i = int(path.rsplit("/", 1)[1])
            try:
                if i not in servers:
                    require(logged, "shell")    # linhas de comando podem trazer dados sensíveis: só quem pode abrir a console
                return self.send(200, processes(i))
            except Refuse as e:
                return self.send(409, e.out)
            except subprocess.TimeoutExpired:
                return self.send(504, {"error": "timeout"})
        if path == "/api/compose":
            if not logged:
                return self.send(401, {"error": "session"})
            q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
            if not re.fullmatch(r"\d{1,10}", q.get("vmid", "")):
                return self.send(400, {"error": "invalid"})
            try:
                return self.send(200, read_compose(int(q["vmid"]), q.get("project", "")))
            except Refuse as e:
                return self.send(409, e.out)
            except subprocess.TimeoutExpired:
                return self.send(504, {"error": "timeout"})
        if m := re.fullmatch(r"/api/(notas|tarefas|tarefa|redes|snapshots|backups|copia|disco)(?:/(\d{1,10}))?", path):
            if not logged:
                return self.send(401, {"error": "session"})
            q = parse_qs(urlsplit(self.path).query)
            if (m[1] not in ("tarefa", "redes")) != bool(m[2]):
                return self.send(404, {"error": "notfound"})
            try:
                if m[1] == "snapshots":
                    return self.send(200, read_snapshots(int(m[2])))
                if m[1] == "backups":
                    if not may(logged)["backup"] and not may(logged)["restore"]:
                        require(logged, "restore")
                    g = known(int(m[2]))
                    return self.send(200, {"list": [b for b in read_backups() if b["vmid"] == g["id"] and b["kind"] == g["type"]], "bad": backups["bad"], "off": [{"name": n, "read": backups["read"].get(n)} for n in backups["off"]], "to": stores("backup")})
                if m[1] == "disco":
                    require(logged, "move" if "move" in q else "disk")
                    if "move" in q:
                        return self.send(200, move_form(int(m[2]), q.get("disk", [""])[0]))
                    return self.send(200, read_disk(int(m[2]), q.get("disk", [""])[0], may(logged)["inside"]))
                if m[1] == "copia":
                    vol = q.get("vol", [None])[0]
                    require(logged, "restore" if vol else "clone")
                    return self.send(200, copy_form(int(m[2]), vol))
                return self.send(200, read_notes(int(m[2])) if m[1] == "notas" else read_tasks(int(m[2])) if m[1] == "tarefas"
                                 else bridges() if m[1] == "redes" else read_task(q.get("upid", [""])[0]))
            except Refuse as e:
                return self.send(409, e.out)
            except subprocess.TimeoutExpired:
                return self.send(504, {"error": "timeout"})
            except (PveError, OSError) as e:
                return self.send(502, {"error": "proxmox", "detail": str(e) or type(e).__name__})
        if path == "/api/atualizacoes":
            if not logged:
                return self.send(401, {"error": "session"})
            try:
                i = parse_qs(urlsplit(self.path).query).get("id", ["0"])[0]
                return self.send(200, apt_page(logged, int(i) if re.fullmatch(r"\d{1,10}", i) else 0))
            except Refuse as e:
                return self.send(409, e.out)
        if path in ("/api/unidades", "/api/unidades/uso"):
            if not logged:
                return self.send(401, {"error": "session"})
            try:
                if path.endswith("/uso"):
                    require(logged, "drives")
                    return self.send(200, drive_use(parse_qs(urlsplit(self.path).query).get("id", [""])[0]))
                return self.send(200, {**drive_page(), "can": may(logged)["drives"]})
            except Refuse as e:
                return self.send(409, e.out)
            except subprocess.TimeoutExpired:
                return self.send(504, {"error": "timeout"})
            except (PveError, OSError, RuntimeError) as e:
                return self.send(502, {"error": "proxmox", "detail": str(e) or type(e).__name__})
        if path == "/api/console":
            return self.console(logged)
        if path == "/api/portas":
            if not logged:
                return self.send(401, {"error": "session"})
            q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
            if not re.fullmatch(r"\d{1,10}", q.get("vmid", "")):
                return self.send(400, {"error": "invalid"})
            try:
                return self.send(200, container_ports(int(q["vmid"]), q.get("name", ""), "service" if q.get("kind") == "service" else "docker"))
            except Refuse as e:
                return self.send(409, e.out)
            except subprocess.TimeoutExpired:
                return self.send(504, {"error": "timeout"})
            except (OSError, ValueError) as e:
                return self.send(502, {"error": "inner", "detail": str(e)[:160]})
        if path == "/api/log":
            if not logged:
                return self.send(401, {"error": "session"})
            q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
            try:
                vmid, n = int(q["vmid"]), int(q["n"])
                if q["kind"] not in ("docker", "service"):
                    raise ValueError
                name = q["name"]
            except (KeyError, ValueError):
                return self.send(400, {"error": "invalid"})
            try:
                return self.send(200, read_log(vmid, q["kind"], name, n))
            except Refuse as e:
                return self.send(409, e.out)
            except subprocess.TimeoutExpired:
                return self.send(504, {"error": "timeout"})
        f = WEB / (("index.html" if logged else "login.html") if path == "/" else path.lstrip("/"))
        if f.parent != WEB or not f.is_file() or (path != "/" and f.suffix == ".html"):
            return self.send(404, {"error": "notfound"})
        font = f.suffix == ".woff2"
        data = f.read_bytes()
        if f.suffix == ".html":
            data = data.replace(b"%NODE%", html.escape(NODE).encode())
        self.send(200, data, "font/woff2" if font else
                  (mimetypes.guess_type(f.name)[0] or "application/octet-stream") + "; charset=utf-8",
                  "max-age=2592000" if font else "no-store")

    do_HEAD = do_GET

    def do_POST(self):
        if not self.allowed():
            return
        # Cabeçalho próprio: outro site não consegue mandá-lo sem passar pelo CORS.
        if self.headers.get("X-Painel") != "1":
            return self.send(403, {"error": "denied"})
        key, user = self.session()
        try:
            limit = 262144 if user and self.path in ("/api/ajustes", "/api/services", "/api/stacks", "/api/maquina/horarios", "/api/apps", "/api/apps/ordem", "/api/ritmos", "/api/preferencias", "/api/boot", "/api/notas", "/api/backup/agendamento", "/api/atualizacoes/instalar") else 4096
            d = json.loads(self.rfile.read(min(max(int(self.headers.get("Content-Length", 0)), 0), limit)))
            if not isinstance(d, dict):
                raise ValueError
        except ValueError:
            return self.send(400, {"error": "invalid"})
        if not user and self.path != "/api/entrar":
            return self.send(401, {"error": "session"})
        if self.path in ("/api/entrar", "/api/sair"):
            return self.send(*self.auth_post(d, key))
        if self.path in ("/api/temas", "/api/temas/apagar"):
            try:
                return self.send(200, theme_action(self.path, d))
            except Refuse as e:
                return self.send(409, e.out)
        if self.path in ("/api/servidores", "/api/servidores/apagar"):
            try:
                out = server_action(self.path, d)
                print(f"acao usuario={user!r} servidor={d.get('name')!r} id={d.get('id')} acao={self.path!r} resultado={out}", flush=True)
                return self.send(200, out)
            except Refuse as e:
                return self.send(409, e.out)
        if self.path in ("/api/console", "/api/console/ssh", "/api/console/apagar"):
            try:
                out = console_action(self.path, d)
                print(f"acao usuario={user!r} id={d.get('id')} acao={self.path!r} ssh={d.get('user')!r} por={d.get('auth')!r} resultado={out}", flush=True)
                return self.send(200, out)
            except Refuse as e:
                return self.send(409, e.out)
        if self.path in ("/api/atualizacoes/buscar", "/api/atualizacoes/plano", "/api/atualizacoes/novidades", "/api/atualizacoes/instalar", "/api/atualizacoes/reiniciar"):
            code = 200
            try:
                out = apt_action(self.path, d, user)
            except Refuse as e:
                code, out = 409, e.out
            except subprocess.TimeoutExpired:
                code, out = 504, {"error": "timeout"}
            except (PveError, OSError) as e:
                code, out = 502, {"error": "proxmox", "detail": str(e) or type(e).__name__}
            print(f"acao usuario={user!r} id={d.get('id') or 0} acao={self.path!r} pacote={str(d.get('name'))[:80]!r} resultado={code} {out.get('error', '')}", flush=True)
            return self.send(code, out)
        if self.path in ("/api/unidades/ejetar", "/api/unidades/abrir", "/api/unidades/tirar", "/api/unidades/trim", "/api/unidades/encerrar"):
            code = 200
            try:
                out = drive_action(self.path, d, user)
            except Refuse as e:
                code, out = 409, e.out
            except subprocess.TimeoutExpired:
                code, out = 504, {"error": "timeout"}
            except (PveError, OSError) as e:
                code, out = 502, {"error": "proxmox", "detail": str(e) or type(e).__name__}
            print(f"acao usuario={user!r} acao={self.path!r} pedido={json.dumps(d)[:300]} resultado={code} {out.get('error', '')}", flush=True)
            return self.send(code, out)
        if self.path == "/api/atualizacoes/memoria":
            try:
                out = save_updates(d)
                print(f"acao usuario={user!r} acao='RAM livre para atualizar' resultado={out}", flush=True)
                return self.send(200, out)
            except Refuse as e:
                return self.send(409, e.out)
        if self.path == "/api/monitoramento":
            try:
                out = save_watch(d)
                print(f"acao usuario={user!r} acao='monitoramento' resultado={out}", flush=True)
                return self.send(200, out)
            except Refuse as e:
                return self.send(409, e.out)
        if self.path == "/api/calor":
            try:
                out = save_heat(d)
                print(f"acao usuario={user!r} acao='limite do processador' resultado={out}", flush=True)
                return self.send(200, out)
            except Refuse as e:
                return self.send(409, e.out)
        if self.path in ("/api/backup/agendamento", "/api/backup/pausar", "/api/backup/apagar", "/api/backup/iniciar", "/api/backup/parar"):
            try:
                if self.path.endswith("/parar"):
                    require(user, "jobrun")
                    out = stop_run(d.get("upid"))
                else:
                    out = job_action(self.path, d, user)
                print(f"acao usuario={user!r} acao={self.path!r} id={d.get('id')!r} resultado={out}", flush=True)
                return self.send(200, out)
            except Refuse as e:
                return self.send(409, e.out)
            except (PveError, OSError, subprocess.TimeoutExpired) as e:
                return self.send(409, {"error": "proxmox", "detail": str(e)[:200]})
        if self.path == "/api/ritmos":
            try:
                out = save_pace(d)
                print(f"acao usuario={user!r} acao='perfis de pausa' resultado={out}", flush=True)
                return self.send(200, out)
            except Refuse as e:
                return self.send(409, e.out)
        if self.path in ("/api/stacks", "/api/stacks/apagar", "/api/stacks/ordem", "/api/stacks/acao"):
            try:
                if self.path.endswith("/acao"):
                    if d.get("action") not in ("start", "stop") or not isinstance(d.get("id"), str):
                        raise Refuse("invalid")
                    stack_start(d["id"], d["action"])
                    print(f"acao usuario={user!r} stack={d['id']} acao={d['action']!r} resultado=200", flush=True)
                    return self.send(200, {"ok": True})
                return self.send(200, stack_action(self.path, d))
            except Refuse as e:
                return self.send(409, e.out)
        if self.path == "/api/maquina/horarios":
            try:
                return self.send(200, save_machine(user, d))
            except Refuse as e:
                return self.send(409, e.out)
        if self.path in ("/api/apps", "/api/apps/apagar", "/api/apps/ordem", "/api/apps/grupo", "/api/apps/grupo/apagar"):
            try:
                return self.send(200, app_action(self.path, d))
            except Refuse as e:
                return self.send(409, e.out)
        if self.path == "/api/preferencias":
            try:
                save_prefs(user, d)
                return self.send(200, {"ok": True})
            except Refuse as e:
                return self.send(409, e.out)
        if self.path == "/api/ajustes":
            try:
                restore_settings(d)
                print(f"acao usuario={user!r} acao='restaurar ajustes' resultado=200", flush=True)
                return self.send(200, {"ok": True})
            except Refuse as e:
                return self.send(409, e.out)
        if self.path == "/api/services":
            try:
                if type(d.get("vmid")) is not int or "show" not in d:
                    raise Refuse("invalid")
                choose_services(d["vmid"], d["show"])
                print(f"acao usuario={user!r} vmid={d['vmid']} acao='escolher serviços' resultado=200", flush=True)
                return self.send(200, {"ok": True})
            except Refuse as e:
                return self.send(409, e.out)
        if self.path in ("/api/cpu", "/api/ram", "/api/rede", "/api/notas", "/api/snapshot", "/api/backup", "/api/clonar", "/api/restaurar", "/api/disco", "/api/mover", "/api/disco/apagar", "/api/boot", "/api/host/reiniciar", "/api/host/cancelar"):
            code, out = 200, {"ok": True}
            try:
                require(user, {"cpu": "cpu", "boot": "boot", "ram": "ram", "rede": "net", "notas": "notes", "snapshot": "snapshot", "backup": "backup", "clonar": "clone", "restaurar": "restore", "disco": "disk", "mover": "move", "disco/apagar": "disk"}.get(self.path[5:], "restart"))
                if self.path == "/api/cpu":
                    set_cpu(d.get("vmid"), d)
                elif self.path == "/api/ram":
                    set_memory(d.get("vmid"), d)
                elif self.path == "/api/rede":
                    set_net(d.get("vmid"), d, may(user)["bridge"])
                elif self.path == "/api/notas":
                    set_notes(d.get("vmid"), d)
                elif self.path == "/api/disco":
                    out = grow_disk(d.get("vmid"), d, may(user)["inside"])
                elif self.path in ("/api/mover", "/api/disco/apagar"):
                    out = (move_disk if self.path == "/api/mover" else drop_disk)(d.get("vmid"), d)
                elif self.path in ("/api/snapshot", "/api/backup", "/api/clonar", "/api/restaurar"):
                    out = {"snapshot": snapshot, "backup": backup, "clonar": clone, "restaurar": restore}[self.path[5:]](d.get("vmid"), d)
                elif self.path == "/api/boot":
                    out["changed"] = save_boot(d.get("ids"))
                elif self.path.endswith("/cancelar"):
                    cancel_restart()
                elif "at" not in d:   # reiniciar já tem de ser pedido com todas as letras: {"at": null}
                    raise Refuse("invalid")
                else:
                    restart_host(user, d["at"], d.get("slow", False))
            except Refuse as e:
                code, out = 409, e.out
            except subprocess.TimeoutExpired:
                code, out = 504, {"error": "timeout"}
            except (PveError, OSError) as e:
                code, out = 502, {"error": "proxmox", "detail": str(e) or type(e).__name__}
            print(f"acao usuario={user!r} acao={self.path!r} pedido={json.dumps({k: v for k, v in d.items() if k != 'text'})[:600]} resultado={code} {out.get('error', '')}", flush=True)
            refresh()
            return self.send(code, out)
        try:
            vmid, action, name = int(d["vmid"]), d["action"], d.get("container")
        except (ValueError, KeyError, TypeError):
            return self.send(400, {"error": "invalid"})
        code, out = 200, {"ok": True}
        try:
            if self.path == "/api/guest" and action in POWER["qemu"]:
                if isinstance(d.get("profile"), str):
                    slow_stop(vmid, action, d["profile"])
                elif vmid in slow:
                    raise Refuse("working")
                else:
                    guest_action(vmid, action)
            elif self.path == "/api/guest" and action == "cancel":
                if vmid not in slow:
                    raise Refuse("stopped")
                slow[vmid]["cancel"].set()
            elif self.path == "/api/container" and action in ("start", "stop", "restart") and isinstance(name, str):
                container_action(vmid, name, action)
            elif self.path == "/api/service" and action in ("start", "stop", "restart") and isinstance(name, str):
                service_action(vmid, name, action)
            elif self.path == "/api/project" and action in ("start", "stop", "restart") and isinstance(name, str):
                project_action(vmid, name, action)
            else:
                code, out = 400, {"error": "action"}
        except Refuse as e:
            code, out = 409, e.out
        except subprocess.TimeoutExpired:
            code, out = 504, {"error": "timeout"}
        except Exception as e:
            code, out = 502, {"error": "proxmox", "detail": str(e) or type(e).__name__}
        print(f"acao usuario={user!r} vmid={vmid} container={name!r} acao={action!r} resultado={code} {out.get('error','')}", flush=True)
        wake.set()
        self.send(code, out)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    slots = threading.BoundedSemaphore(48)
    mtime = None

    def tls(self):
        """Contexto TLS; recarrega quando o certificado é renovado."""
        m = os.stat(CERT).st_mtime
        if m != self.mtime:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.minimum_version = ssl.TLSVersion.TLSv1_2
            c.load_cert_chain(CERT, CERT_KEY)
            self.ctx, self.mtime = c, m
        return self.ctx

    def process_request(self, request, addr):
        if not self.slots.acquire(blocking=False):
            return self.shutdown_request(request)
        super().process_request(request, addr)

    def process_request_thread(self, request, addr):
        try:
            super().process_request_thread(request, addr)
        finally:
            self.slots.release()

    def finish_request(self, request, addr):  # já na thread do pedido: aperto de mão lento não trava os outros
        request.settimeout(10)
        with self.tls().wrap_socket(request, server_side=True) as s:
            self.RequestHandlerClass(s, addr, self)

    def handle_error(self, request, addr):
        e = sys.exc_info()[1]
        if not isinstance(e, (ssl.SSLError, OSError)):
            print(f"pedido de {addr[0]}: {e!r}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, leave)
    serve_pace()
    threading.Thread(target=poll_heat, daemon=True).start()
    threading.Thread(target=poll_pve, daemon=True).start()
    threading.Thread(target=poll_agenda, daemon=True).start()
    threading.Thread(target=poll_machines, daemon=True).start()
    threading.Thread(target=poll_pbs, daemon=True).start()
    threading.Thread(target=resume_slow, daemon=True).start()
    threading.Thread(target=poll_cpu, daemon=True).start()
    threading.Thread(target=poll_inner, daemon=True).start()
    threading.Thread(target=poll_reserved, daemon=True).start()
    threading.Thread(target=mend_folders, daemon=True).start()
    threading.Thread(target=poll_backups, daemon=True).start()
    threading.Thread(target=poll_servers, daemon=True).start()
    threading.Thread(target=poll_drives, daemon=True).start()
    threading.Thread(target=poll_updates, daemon=True).start()
    threading.Thread(target=poll_guest_updates, daemon=True).start()
    srv = Server(BIND, H)
    srv.tls()
    srv.serve_forever()
