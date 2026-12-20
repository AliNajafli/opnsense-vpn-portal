# OPNsense OpenVPN User Portal

A small self-service web portal for OPNsense (Community or Business) OpenVPN users.
Users sign in with their existing firewall account and can:

- see whether they are connected, from where, and how much traffic they used (live, refreshes every 15 s)
- download their personal OpenVPN profile (`.ovpn`)
- change their own password

No database. All state stays in OPNsense. About 300 lines of Flask.

Tested against OPNsense 26.7 with an OpenVPN server in "Server (TLS + User Auth)" mode.
Other versions may need small changes to the API calls; `scripts/probe_api.sh` shows what your firewall returns.

> **Security warning.** The portal hands out files containing private keys and can change firewall passwords.
> Run it behind HTTPS, ideally reachable only from your LAN/VPN, and give its API key the minimum privileges below.

## How it works

```
Browser --HTTPS--> Caddy/nginx --> Flask portal --API key--> OPNsense
```

## 1. Prepare OPNsense

1. **System > Access > Users**: create a user `vpn-portal` (long random password; it never logs in) and generate an API key for it. Keep the downloaded key and secret; they are different values.
2. Give that user only these privileges: `System: User Manager` (or `System: Access: Users`), `VPN: OpenVPN: Client Export`, and an OpenVPN status/instances privilege.
3. Every VPN user needs a user certificate (System > Trust > Certificates) linked to their user. The portal finds it through the client-export account list.
4. Allow the portal host to reach the firewall's GUI port.
5. If the portal reaches the firewall by a hostname, add it under **System > Settings > Administration > Alternate Hostnames**.

## 2. Install (Debian/Ubuntu)

```bash
apt update && apt install -y python3-venv git curl caddy
useradd -r -m -d /opt/vpn-portal portal
git clone https://github.com/YOU/opnsense-vpn-portal /opt/vpn-portal
cd /opt/vpn-portal
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
cp .env.example .env && chmod 600 .env
```

Edit `.env` (see the comments inside), then discover your values:

```bash
OPN_URL=https://FIREWALL KEY=... SECRET=... ./scripts/probe_api.sh
```

Put the OpenVPN server's `vpnid` in `OPENVPN_VPNID` and a template key in `EXPORT_TEMPLATE`.

```bash
chown -R portal:portal /opt/vpn-portal
cp deploy/vpn-portal.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now vpn-portal
cp deploy/Caddyfile.example /etc/caddy/Caddyfile   # edit the hostname
systemctl reload caddy
```

Docker alternative: `docker compose up -d --build`.

## 3. TLS to the firewall

The portal verifies the firewall's certificate. `OPN_URL` must use a hostname (or IP) that the certificate covers.
If the GUI uses a private CA, export it and set `OPN_VERIFY=/path/to/ca.pem`.
`OPN_VERIFY=false` is only for short LAN tests.

## Configuration

| Variable | Meaning |
|---|---|
| `OPN_URL`, `OPN_KEY`, `OPN_SECRET` | Firewall address and API credentials |
| `OPN_VERIFY` | `true`, `false`, or path to a CA file |
| `OPENVPN_VPNID` | OpenVPN server id; empty uses the first one |
| `EXPORT_TEMPLATE` | `PlainOpenVPN`, `ArchiveOpenVPN` or `ViscosityVisz` |
| `VPN_HOSTNAME` | Public address written into profiles |
| `PORTAL_TITLE` | Name shown in the page |
| `SECRET_KEY` | Session signing key (random, 64 hex chars) |
| `MIN_PASSWORD_LENGTH`, `SESSION_MINUTES`, `COOKIE_SECURE` | Policy |

## Troubleshooting

`journalctl -u vpn-portal -f` shows the real API error behind any "firewall can't be reached" message.

| Symptom | Likely cause |
|---|---|
| `certificate verify failed` | Hostname not in the firewall certificate, or missing CA file |
| `401` from the API | Wrong key or secret (they must differ) |
| `403` from the API | The API user lacks a privilege |
| "No VPN certificate is set up" | The user has no certificate linked in OPNsense |
| Can't log in over `http://` | The session cookie is `Secure`; use HTTPS |

## Limitations

- Password checks use a GUI login, so OpenVPN accounts with a TOTP second factor are not supported yet.
- Login throttling is in memory, so run one worker (`-w 1`).
- Local OPNsense users only; other authentication servers are untested.

## License

MIT
