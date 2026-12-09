# The engine as a Linux system's service

What a package for Linux installs beside `novra` and `novrad` in
`/usr/bin`, so that the engine runs as the system's service and the users
of the group `novra` drive it, from the app or the command line. Novra's
packages for Linux ([the app](https://github.com/iprodev/Novra)) are
made with these files.

| File | Installed as |
|---|---|
| `novrad.service` | `/usr/lib/systemd/system/novrad.service` |
| `novra.sysusers` | `/usr/lib/sysusers.d/novra.conf` |

The service runs `novrad -dir /var/lib/novra -socket /run/novra/novrad.sock
-socket-group novra` as root, with no rights of root's but those it needs
(`CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`). The socket is open to everyone
to knock on; the engine asks the system who is there and answers root and
the members of `novra`, by the groups of their program or by the user
database, so that someone added to the group is let in at once, without
logging in again. Anyone else is told the command that would let them in:

```sh
sudo usermod -aG novra "$USER"
```

The group's members may do everything but name the files of routing lists
(`routing.lists`): the engine reads those as root, so only root may.

`novra` turns to this engine by itself when its user has none of their own
(no `-dir` given, no `NOVRA_DIR` set): `novra status`, `novra profile add`,
`novra up` work as they are.

By hand, without a package:

```sh
sudo install -m 0755 novra novrad /usr/bin/
sudo install -m 0644 novrad.service /usr/lib/systemd/system/
sudo install -m 0644 novra.sysusers /usr/lib/sysusers.d/novra.conf
sudo systemd-sysusers novra.conf
sudo usermod -aG novra "$USER"
sudo systemctl enable --now novrad
novra profile add 'novra://…'
novra settings set tun.enabled true
novra up <profile>
```
