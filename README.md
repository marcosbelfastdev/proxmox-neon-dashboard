# Proxmox Neon Dashboard

A single-page dashboard for one Proxmox VE host: guests, Docker containers, and system services in one place, with a neon look you can change.

![Dashboard with example data](docs/screenshot.png)

- **Live view** of CPU, RAM, disks, network, temperature, and fan, for the host and for each VM and container.
- **Power buttons that match the state**: VMs can shut down, restart, suspend, hibernate, resume, or be forced to stop; LXC containers can start, stop, and restart. Buttons that make no sense right now aren't shown.
- **Start, stop, and restart** the Docker containers inside LXC guests, one by one or a whole Compose project at a time. Services get the same buttons.
- **Logs** of every container and service, in a window you can expand: newest lines first, earlier ones as you scroll up, new ones as they arrive, with copy and download.
- **Compose files**: the YAML of each project, found through Docker's own labels and colored with your theme.
- **Console**: a real terminal in a window you can expand, in the colors of your theme. Running containers open straight from the host, as root, with nothing to set up, or over SSH if you turn that on for the container. VMs and the host use SSH, with the dashboard's key or a password typed each time. A machine can have several SSH connections, for different users or addresses: with one, the button opens it; with more, it asks which. Remote machines use the connection they already have.
- **Pauses between containers**: profiles that say how many seconds to wait between one container and the next, with one number for shutting down and another for starting. A machine can have its own profiles; the others use the global ones. When you shut down or restart a machine, the dashboard asks which profile to use, or none. It closes the containers one at a time and only then turns the machine off, and you can cancel halfway. Restarting the host can do the same in every machine first. Your own scripts on the host can ask for the pauses too: `curl -sf --unix-socket /run/painel-pve.sock http://painel/pausa` (root only) prints one line per machine with the seconds for starting and for shutting down. After a normal shutdown, the containers start one at a time too, databases first.
- **Processor limit by heat**: your own profiles lower the processor’s top speed when it reaches a temperature, when the fan reaches a speed, or whichever comes first, and give it back step by step once it cools down. The host card shows the clock speed and the limit in effect. It needs an Intel processor with the `intel_pstate` driver, and it’s off until you turn it on.
- **Remote machines**, over SSH: a NAS, a cloud VM, a Mac, with or without Docker. They show the same CPU, RAM, disk, containers, and services as your guests, with the same buttons, plus the free space on every other local disk that's mounted, such as USB drives. If only one of your LXC guests can reach the machine (through a VPN, for example), the connection can go through that guest.
- **Stacks**: your own groups of containers and services from different machines, started in order and stopped in reverse with one button. Adding a container that belongs to a Compose project offers the whole project. Drag the cards into your order, or keep them alphabetical.
- **Containers inside a Linux VM** with the QEMU guest agent show up on its card, with the same buttons, logs, and Compose files. The list is read every five minutes and right after each action.
- **CPU**: change the cores of a container, or the sockets and cores of a VM, up to what the host has. While a VM is on, its card shows the new configuration as not in effect yet.
- **Ports and App View**: click a container to see every port it exposes, where each one opens (the network, only the machine, or only other containers), and whether it speaks HTTP or HTTPS. Web ports can go to App View, a page of links with your own names and as many addresses per item as you want (containers, system services, and pages with neither), addresses, and groups, where you also start, stop, restart, and read the log of the container behind each link. If the container belongs to a Compose project, the buttons of the card act on the whole project, and a list that folds shows each container with its own buttons. Addresses behind a reverse proxy are suggested from the DNS server the container's machine uses. Drag to reorder or to move something into a group.
- **Schedules**: stacks that start and stop on their own, with as many times as you want and the days of the week for each one. Each container or service can be in only one schedule. A stop missed because the host was off runs only up to an hour late; a missed start still runs within a day.
- **Processes** of the host and of each machine, in a window like htop: sort by CPU, memory, name, or any column, filter, and open one to see its full command and the container or service it belongs to. A stack has it too, with only its own processes or those of all its machines. Containers need nothing installed; VMs need the QEMU guest agent.
- **CPU and network history** of the host on one card, from the last minute to the last 30 days, on the same time axis.
- **Charts you can switch off**: the eye next to the host CPU chart and the one next to the network chart turn each of them on or off with one click.
- **Memory, network, and notes** of each machine, on its card: swap in use, disks, and interfaces, with a pencil that changes RAM, swap, bridge, VLAN, IP address, firewall, and notes. A container can't be given less memory than it's using.
- **Every disk has its own bar**: how full it is, as the guest's own system reports it. When the system doesn't say, such as a disk without a drive letter in Windows or a VM without the guest agent, the bar shows how much was written to the disk (LVM-thin and ZFS).
- **Disks**: make a disk bigger and choose, in a table, which volumes inside the machine get the new space and how much each. Works on containers and on Linux VMs with the guest agent: ext4, XFS, and Btrfs, on LVM, on the last partition, or on the whole disk. On other systems only the disk grows. Move a disk to another storage; the old one is kept until you delete it.
- **Tasks**: what Proxmox did with each machine, with the log.
- **Drives**: see how full each USB drive is, even one that isn’t mounted (read without writing to it) or that you ejected (as of then). Eject a USB drive whatever is on it (ZFS, ext4, XFS, Btrfs, NTFS, exFAT, LVM, LUKS): if something is using it, the dashboard shows which machines and which programs of the server, so you can shut down or end each one; then it turns off its Proxmox storage, closes everything, and lets go of the drive; one click opens it again. For SSDs, turn on the automatic and the monthly TRIM of each ZFS pool and the weekly one of the other file systems, or run one now.
- **Backup**: Proxmox's backup schedules with every field (General, Notifications, Retention, Note Template, Advanced); create, change, pause, delete, or run them now, and follow a running backup with a 0–100% bar and its live log. For each storage, it shows the whole path with the name used in each place: schedule, Proxmox storage, Proxmox Backup Server datastore, and folder or S3 endpoint and bucket. Every Proxmox Backup Server is included, whether or not Proxmox uses it as storage: the ones that run on this host, or that you added as remote machines, also show their datastores, S3 endpoints, remotes, jobs, and recent errors (read-only).
- **Snapshots, clones, and backups**: take, roll back, and delete snapshots, even of containers that use folders from the host (the dashboard shuts the container down, removes the folders for a moment, puts them back, and turns it on again); copy a machine; back it up; and restore a backup as a new machine or over the current one. Copies stay off, don't start with the host, and get new MAC addresses. If the backup storage is turned off, you still see the last list it gave.
- **Quiet when nobody is looking**: it reads what's inside your guests and remote machines only while a page is open and visible, so a closed tab costs them no CPU.
- **Boot order**: drag every VM and container into place and save it all at once. Only the numbers that need to change are written.
- **Restart the host**, now, after some time, or on a date and time, with a warning about what stops and what won't come back on its own.
- **No leftovers**: a container, service, or guest that no longer exists disappears from your cards and stacks, and leaves the settings after 24 hours. The wait is there because an update can remove a container for a moment.
- **Fold what you don't need**: a closed card shows only the name, CPU, and RAM. Open it, and disks and details, containers, services, and each Compose project open and close on their own. Stacks fold too. Your browser remembers all of it.
- **Your order**: group cards by CT, VM, and remote machine, and sort them by number or name.
- **Reserved vs. real**: how much RAM and disk you've promised to guests compared with what the host has.
- **Sign-in with your Proxmox realms**: PAM, PVE, LDAP, AD, and OpenID.
- **33 themes in seven styles, and an editor**; each comes with its own collection of backgrounds, and any color or pattern can go behind it; nine languages (English for the US, UK, Canada, and Australia; Portuguese for Brazil and Portugal; Spanish for Spain and Mexico; German), and one file to download or restore all your settings.

The server is one Python file that uses only the standard library. There is nothing to build and no database.

## Install

Open the shell of your Proxmox VE host (in the Proxmox web page: your node, then **Shell**) and paste:

```sh
bash -c "$(curl -fsSL https://raw.githubusercontent.com/marcosbelfastdev/proxmox-neon-dashboard/main/install.sh)"
```

It shows menus for the language, the address, and the port, with an answer already suggested, and asks before it changes anything. In a terminal without `whiptail`, or with `TEXT=1`, it asks in plain text. At the end it shows the link to open. The browser warns about the certificate if your Proxmox still uses its self-signed one.

**To update or remove it**, paste the same line again and choose.

The installer creates the role `PainelPVE`, the user `painel@pve` with an API token, `/etc/painel-pve.env`, and the service `painel-pve`.

It has been running on one Proxmox VE 9 host. The install script itself has only been tested against simulated Proxmox commands, so read it before you run it, and please open an issue if something fails. Only one node is supported, not clusters.

## Security: read this first

- **It runs as root on the host**, because it uses `lxc-attach` to read and control what's inside LXC guests.
- **Don't expose it to the internet.** By default it only answers private networks (`ALLOWED_NETS`) and only for the address in `HOST`.
- Only Proxmox users with `VM.Audit`, `VM.PowerMgmt`, and `VM.Console` on `/vms` can sign in. Accounts with two-factor authentication in Proxmox can't sign in with a password yet; use OpenID for those.
- **Changing CPU, memory, network, notes, and boot order, and restarting the host:** the dashboard's API token can't do these. The dashboard runs them as root on the host, only after checking that the person signed in has the permission in Proxmox: `VM.Config.CPU`, `VM.Config.Memory`, `VM.Config.Network`, or `VM.Config.Options` on `/vms`, `SDN.Use` to choose the bridge or VLAN, or `Sys.PowerMgmt` on `/nodes`. Without it, the buttons aren't shown and the request is refused. A scheduled restart is a systemd timer named `painel-pve-reinicio`.
- **Snapshots, clones, and backups** also run as root, after the same check: `VM.Snapshot` for snapshots, `VM.Backup` for backups, `VM.Clone` and `VM.Allocate` for clones, and `VM.Allocate` and `VM.Backup` for restores, on `/vms`. All but snapshots also need `Datastore.AllocateSpace` on `/storage`. Restoring over a machine erases its current disks first, so the machine must be off and you type its number to confirm.
- **Backup schedules** need `Sys.Modify` on `/` and `Datastore.Allocate` on `/storage`; running one now also needs `VM.Backup` on `/vms` and `Datastore.AllocateSpace` on `/storage`. As in Proxmox, only `root@pam` can change `script`, `tmpdir`, and `dumpdir`; for everyone else they are kept as they are. Backup servers are read with `proxmox-backup-debug` inside the machine, with no extra password; access keys and passwords are never kept or sent to the browser.
- **Server updates** are looked for every 6 hours (`apt-get update`; nothing is installed on its own). Seeing them needs `Sys.Modify` on `/nodes/<node>`; installing one package or all of them needs `Sys.Modify` and `Sys.Console` on `/`, and runs as root in its own systemd unit. You see exactly what will be installed or removed first, your configuration files are kept, and it refuses to remove Proxmox itself.
- **Updates inside machines:** the same window is on the card of every running container, VM with the guest agent, or remote machine that uses `apt`. Lists are looked for every 6 hours, one machine at a time; nothing is installed on its own. It needs `VM.GuestAgent.Unrestricted` on `/vms`, like opening a terminal, and on remote machines root or passwordless `sudo`. The installation runs on its own inside the machine, so it goes on if the dashboard restarts or the connection drops.
- **Restart needed:** the restart button changes color when the system asks for a restart, a newer kernel is installed, or programs are still running files an update has replaced. Remote machines show a restart button only then.
- **Memory for updates:** a small container that has less than 512 MB of free RAM gets more only while it installs updates from the panel, then goes back. The amount is in Settings.
- **Times for a whole machine:** the clock on each card turns a container or VM on or off, or restarts it, at chosen times and days. A VM can also hibernate or suspend, and its start can apply to any state or only when it is off, hibernated, or suspended. A remote machine can be turned off or restarted but not turned on, because once off it cannot hear SSH. If a machine is due to turn off or restart while its containers are scheduled to be on, the machine comes first, unless you choose on its card to give way to them. It never turns off or restarts in the first minutes after it, or something scheduled in it, turns on (10 by default). Conflicting times are pointed out before saving.
- **Drives** (eject, open again, TRIM) need `Sys.Modify` on `/` and `Datastore.Allocate` on `/storage`, and run as root. The drive Proxmox runs from, and drives that share a pool or volume group with others, can’t be ejected.
- **Disks** need `VM.Config.Disk`, plus `Datastore.AllocateSpace` to move one. Sharing the space inside a VM runs commands as root in it through the guest agent, only for people with `VM.GuestAgent.Unrestricted`: `sfdisk`, `partx`, `pvresize`, `lvextend`, and the tool of each filesystem. Nothing is moved or shrunk. Have a backup before you do it.
- **Remote machines:** the dashboard has its own SSH key in `/var/lib/painel-pve/ssh`. Whoever holds that key can run commands on the machines you add, as the user you chose. To start and stop services on Linux, that user must be root or have passwordless `sudo` for `systemctl`. On a Mac, the dashboard handles only that user's own services, and only while the user is logged in. The key isn't part of the settings file you download.
- **Pauses between containers:** while a pause profile applies to an LXC container or a Linux VM with Docker and systemd (a VM also needs the QEMU guest agent), the dashboard installs a small script (`/usr/local/sbin/neon-pace`) and a service (`neon-pace.service`) in it. They stop the containers at shutdown and start them again at boot. Containers with `restart: always` are switched to `unless-stopped` while the machine is off, because Docker would start them all at once, and go back to `always` when they are up. Turning the profiles off removes both. After a power cut or a forced stop there is no list to follow, so Docker starts everything at once, as usual.
- **Console of containers:** by default it opens as root, without a password, straight from the host (`lxc-attach`, like `pct enter`). Only people with `VM.GuestAgent.Unrestricted` on `/vms` can open it that way or see the button for it. Turning on SSH for a container changes how its console opens; it doesn't take that permission away.
- **Console over SSH:** anyone who can sign in to the dashboard can open the connections you set up, as the SSH user you chose. Passwords are typed in the console and never stored. If you added a remote machine before the console existed, change `restrict` to `restrict,pty` on the dashboard's line in its `authorized_keys`.

## Configuration

Edit `/etc/painel-pve.env` and run `systemctl restart painel-pve`.

| Variable | Default | What it does |
|---|---|---|
| `HOST` | required | Name or IP you type in the browser, without the port |
| `PORT`, `BIND` | `8443`, `0.0.0.0` | Where it listens |
| `ALLOWED_NETS` | private IPv4 ranges | Networks that can connect, separated by commas |
| `PVE_NODE` | host name | Node name in Proxmox |
| `PVE_NAME` | same as `PVE_NODE` | Name in the certificate of the Proxmox API |
| `TLS_CERT`, `TLS_KEY` | the Proxmox certificate | Certificate for the dashboard |
| `NIC` | default route | Network interface in the chart, up to 10 minutes; longer periods come from Proxmox and add up all physical interfaces |
| `OPENID_PATH` | `/openid` | OpenID return path. Allow `https://HOST:PORT/openid` in your provider |
| `FRAME_ANCESTORS` | none | Sites that can embed the dashboard, separated by spaces |
| `IP_TAG_PREFIX` | none | If you tag guests with the end of their IP (`1.20`), the beginning (`192.168.`) |
| `DATA_DIR` | `/var/lib/painel-pve` | Settings, sessions, and the SSH key |

Everything you customize is in `/var/lib/painel-pve/ajustes`. Back up that folder.

**Your own warnings.** To show a message before someone shuts down a guest or stops a container, service, or stack, create `/var/lib/painel-pve/ajustes/avisos.json`:

```json
{
  "101": {"en-US": "Remote access goes through this one."},
  "102/*": {"en-US": "People can’t sign in while this is off."},
  "*/updater": {"en-US": "Updates stop while this is off."}
}
```

**Another language.** Copy `lang/en-US.json`, translate it, and run `python3 confere-idiomas.py` to check it. For a regional variant, start the file with `"_base": "es-ES"` (or another complete language) and write only what differs.

## Uninstall

Paste the install line again and choose to remove it. It asks whether to delete your settings too. If you keep them, they stay in `/var/lib/painel-pve`, with the options from `/etc/painel-pve.env` (without the API token), and a new install uses them.

## Notes

`python3 tests/demo.py` opens the dashboard with made-up machines, without Proxmox, and `python3 -m unittest discover -s tests` runs the tests.

Code comments and some internal names are in Portuguese. Issues and pull requests in English or Portuguese are welcome.

[MIT license](LICENSE). The fonts Orbitron and JetBrains Mono use the SIL Open Font License, and some icons come from Tabler Icons and the terminal is xterm.js, both under the MIT license (see `licenses/`). Not affiliated with Proxmox Server Solutions GmbH.
