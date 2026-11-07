# 02: WireGuard and Reverse SSH Tunnels

Lab work. Connected a testing appliance (Kali) back to a home base (Ubuntu) two ways, broke each path on purpose, and documented how to tell the failures apart. Modeled on an appliance that sits inside a client network and has to call home.

## Topology

```
 Windows host (management only: 127.0.0.1:2201 -> Ubuntu, 127.0.0.1:2202 -> Kali)
        |
 VirtualBox NAT Network "labnet"  192.168.50.0/24
        |
   +----+-------------------------------+
   |                                    |
 Kali appliance                   Ubuntu home base
 192.168.50.3                     192.168.50.4
 wg0 10.10.0.2  --- UDP 51820 --> wg0 10.10.0.1
 autossh        --- TCP 22 -----> sshd
                                  127.0.0.1:2222 --> back to Kali sshd (port 22)
```

| Role | Host | labnet address | WireGuard address |
|---|---|---|---|
| Appliance in the "client network" | Kali | 192.168.50.3 | 10.10.0.2 |
| Home base | Ubuntu 24.04 | 192.168.50.4 | 10.10.0.1 |

The host-side port forwards on `labnet` only exist so I can paste commands from one terminal. They are not part of the design.

## Method 1: WireGuard

Full network access between the two ends over one UDP port.

| Setting | Home base (server) | Appliance (client) |
|---|---|---|
| Address | 10.10.0.1/24 | 10.10.0.2/24 |
| ListenPort | 51820 | random (assigned at start) |
| Peer AllowedIPs | 10.10.0.2/32 | 10.10.0.0/24 |
| Endpoint | none (waits for the client) | 192.168.50.4:51820 |
| PersistentKeepalive | not set | 25 |

Key handling: each side generated its own key pair with `umask 077`. Private keys stay in `/etc/wireguard` (root, mode 600). The config files were written by reading the private key from its file, so no private key was typed or pasted anywhere. Only sanitized `*.conf.example` files are in this repo (see `configs/`).

Notes:

- The client's `AllowedIPs = 10.10.0.0/24` is a split tunnel. Only tunnel traffic goes through WireGuard and everything else keeps its normal route.
- `PersistentKeepalive = 25` keeps a NAT mapping alive when the appliance sits behind a client firewall.
- The tunnel starts at boot on both machines with `systemctl enable wg-quick@wg0`.
- Kali runs `ufw` with default deny incoming and the tunnel still works, because Kali starts the UDP exchange and the replies belong to that flow. Ubuntu's firewall was off in this lab. On a host running `ufw`, allow `51820/udp`.
- Result: handshake on both sides, and pings across 10.10.0.x in both directions at 1 to 3 ms.

## Method 2: reverse SSH

Used when the client allows outbound SSH but nothing else. The appliance dials out, and the home base reaches back through the connection the appliance opened.

```
ssh -N -i ~/.ssh/id_ed25519_tunnel \
    -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
    -R 2222:127.0.0.1:22 <user>@192.168.50.4
```

From the home base: `ssh -i ~/.ssh/id_ed25519_homebase -p 2222 kali@127.0.0.1`

- Two separate keys. The tunnel key lives on the appliance and logs in to the home base. The operator key lives on the home base and logs in to the appliance (password login is disabled on Kali).
- The listener on the home base binds to loopback only (`127.0.0.1:2222` and `[::1]:2222`), so nothing else on the network can use the tunnel.
- `ExitOnForwardFailure=yes` makes a failed port forward exit with an error instead of connecting with no working tunnel.

### Restricting the tunnel key

The key on an appliance in a client network should do exactly one thing. On the home base, its `authorized_keys` line is prefixed with:

```
restrict,port-forwarding,permitlisten="localhost:2222",command="/bin/false"
```

| Test with the restricted key | Result |
|---|---|
| Run a command (`hostname`) | Nothing printed, exit 1 (before the restriction it printed the hostname) |
| Open a different listener (`-R 2223:...`) | `remote port forwarding failed for listen port 2223`, exit 255 |
| Open the allowed listener (the real tunnel) | Works |

### Running it as a service

`reverse-ssh.service` runs `autossh -M 0` as an unprivileged user with `Restart=always` and `RestartSec=10`. `-M 0` turns off autossh's own monitor port, so dead-connection detection comes from the `ServerAlive` options. It is enabled at boot. A sanitized copy is in `configs/`.

Two recovery paths were observed:

- Clean exit (killing the ssh child): autossh exits, systemd restarts the service about 10 seconds later, and a new ssh child PID appears.
- Failed connection (home base unreachable): ssh exits with status 255 and autossh respawns it directly, roughly every 3 seconds, until the home base answers.

## When each method fits

| Method | Fits when | Costs |
|---|---|---|
| WireGuard | UDP out is allowed and you want full network access to the appliance side | Needs a UDP port, keys on both ends, and AllowedIPs kept correct |
| Reverse SSH | Only outbound SSH (TCP 22) is allowed, or the client refuses UDP | One forwarded port per service, and it depends on the SSH session staying alive |

## Failure tests

Each failure was caused on purpose and fixed. The pattern of what still works tells you which layer is broken.

| Test | How it was caused | What was observed | Fix |
|---|---|---|---|
| Wrong AllowedIPs | Server peer set to 10.10.0.3/32 instead of 10.10.0.2/32 | Handshake succeeded on both sides, but pings got 100% loss. Server counters stayed tiny (180 B received). | Correct the peer's AllowedIPs and restart `wg0` |
| UDP 51820 blocked | `iptables -I INPUT -p udp --dport 51820 -j DROP` on the server | No handshake, `0 B received` on the client. The DROP rule counted 4 packets (704 B), so the server received the handshakes and discarded them. | Remove the rule |
| Wrong peer public key | Random valid-format key in the client's `[Peer]` | No handshake, `0 B received`. A capture on the server showed a 148-byte handshake from the client about every 5 seconds and no replies. | Restore the correct server public key and restart `wg0` |
| Duplicate reverse tunnel | Started a second tunnel while the first held port 2222 | `remote port forwarding failed for listen port 2222`, and only the original process survived | Stop the stale tunnel first, or let one service own the port |
| Tunnel dies | Killed the tunnel process | No listener on 2222 at the home base, and `ssh -p 2222` returned `Connection refused` | Restart the tunnel (the service does this automatically) |

## Reboot test

Both VMs were shut down and started again, Kali first and Ubuntu second, with no logins at either console.

- Kali's tunnel service retried against an unreachable home base (`No route to host`, restart count reached at least 7) until Ubuntu finished booting.
- After Ubuntu had been up 3 minutes: WireGuard showed a handshake 1 minute 9 seconds old, the `127.0.0.1:2222` listener was present, and `hostname` through the tunnel returned `kali`.
- `wg-quick@wg0` and `reverse-ssh` were both `active` on Kali.

## Troubleshooting

| Symptom | Likely cause | Check | Fix |
|---|---|---|---|
| `wg show` has no `latest handshake` and `0 B received` | UDP port blocked, wrong endpoint, or wrong peer public key | A packet capture on the server for `udp port 51820` and the server's firewall counters | If packets arrive and nothing returns, check the public keys. If nothing arrives, check the endpoint and the firewall. |
| Handshake is recent but ping fails | AllowedIPs does not match the source address | `wg show` on the server and compare `allowed ips` with the client's tunnel address | Correct AllowedIPs and restart the interface |
| `wg-quick up` says `wg0 already exists` | Interface already running | `ip link show wg0` | `wg-quick down wg0` then `up`, or leave it |
| Reverse tunnel prints `remote port forwarding failed` | The port is already held (stale tunnel) or the key's `permitlisten` does not match | `ss -tlnp \| grep 2222` on the home base and `pgrep -af ssh` on the appliance | Remove the stale session, or fix `permitlisten` |
| `Connection refused` on the home base's port 2222 | The appliance's tunnel is down | `systemctl status reverse-ssh` and `journalctl -u reverse-ssh` on the appliance | Restart the service. If it keeps failing, read the journal for the reason. |
| Tunnel key logs in but commands print nothing | Restriction is working as intended | Look at the key's options in `authorized_keys` | Use the operator key for shell access instead |

## Not tested

- Both VMs share one subnet with no NAT or firewall between them. The UDP block was simulated with a firewall rule on the server, not a firewall in the path, and a failure that depends on a NAT mapping expiring (a missing keepalive) could not be reproduced here.
- Dead-connection detection (about 90 seconds with `ServerAliveInterval=30` and `ServerAliveCountMax=3`) is configured but was tested only by killing the process, not by dropping the network.
- WireGuard and the reverse tunnel were tested on one IPv4 subnet only.
