# Cohort

Cohort is a private, peer-to-peer file sharing application built around encrypted **data rooms**. You create a room, invite people to it, and its files sync directly between the members' devices. There is no central server, no account, and no company in the middle.

- **End-to-end encrypted.** File contents, file names and room names are encrypted before they leave your device, and stay encrypted on disk.
- **Post-quantum cryptography.** Members are authenticated with ML-DSA-65, and keys are exchanged with ML-KEM-768. Data is encrypted with XChaCha20-Poly1305.
- **Peer to peer.** Devices connect directly over QUIC, TCP, or WebSocket over TLS (HTTPS). Members that are reachable from the internet help the others connect.
- **Roles.** Each member is a replica, reader, writer, admin or owner. A **replica** stores and passes on encrypted data but cannot read it, so it can run on a server you do not fully trust.
- **Invites.** An invite is a file, encrypted with a separate 12-word phrase. It works once and expires after 30 days by default.

Replicas cannot see content, but they do see some metadata: member IDs and roles, IP addresses, and the sizes and timing of changes.

> Cohort is at an early stage and has not had an independent security audit. Keep your own backups of important files.

The protocol is specified in [cohort-p2p.md](cohort-p2p.md).

## Installation

Download the latest version from the [Releases page](https://github.com/niklaswall/cohort-p2p/releases). The Windows and Linux packages are for 64-bit x86, the macOS packages for Apple silicon (M1 or later; Intel Macs are not supported). `<version>` below stands for the version you downloaded, for example `0.2.0`.

| System | Package |
|--------|---------|
| Windows | `cohort-<version>-windows-x86_64-setup.exe` |
| macOS | `cohort-<version>-macos-aarch64.dmg` |
| Debian, Ubuntu | `cohort-<version>-linux-x86_64.deb` |
| Other Linux | `cohort-<version>-linux-x86_64.AppImage` |
| Linux, command line only | `cohort-cli-<version>-linux-x86_64.tar.gz` |
| Windows, command line only | `cohort-cli-<version>-windows-x86_64.zip` |
| macOS, command line only | `cohort-cli-<version>-macos-aarch64.tar.gz` |

The Linux packages need glibc 2.35 or newer (Ubuntu 22.04, Debian 12, or later). The macOS packages need macOS 13 or newer. The app uses the `.app.tar.gz` file to update itself; you do not need it.

### Windows

Run the setup program. It is not code-signed, so Windows SmartScreen may warn about it: choose **More info**, then **Run anyway**.

### macOS

Open the `.dmg` and drag **Cohort** to **Applications**. Start it from there, not from the disk image, or it cannot update itself.

The app is not notarized by Apple, so macOS blocks it the first time. Close the warning, open **System Settings → Privacy & Security**, scroll down, and choose **Open Anyway** next to Cohort. If macOS asks whether Cohort may find devices on your local network, allow it to sync directly with members on the same network.

macOS also blocks the command line program if you downloaded it with a browser. After unpacking it, run `xattr -d com.apple.quarantine cohort`.

### Debian and Ubuntu

```sh
sudo apt install ./cohort-<version>-linux-x86_64.deb
```

### AppImage

```sh
chmod +x cohort-<version>-linux-x86_64.AppImage
./cohort-<version>-linux-x86_64.AppImage
```

If it complains about FUSE, install FUSE 2 (`libfuse2` on Ubuntu 22.04, `libfuse2t64` on 24.04).

### Verify the download (optional)

Each release has a `SHA256SUMS.txt`. Put it in the same folder as the download and run:

```sh
sha256sum --check --ignore-missing SHA256SUMS.txt
```

On macOS, use `shasum -a 256` instead of `sha256sum`.

### Updates

From the first version after 0.2.0, the app looks for a new release on GitHub after you unlock it, and then once a day. It never installs anything without asking.

| Package | Update |
|---------|--------|
| Windows, macOS, AppImage | Choose **Install and restart**. |
| `.deb` | The app tells you about the new version. Download it and install it as above. |
| Command line | Replace the program by hand. |

The app only accepts releases signed with the project's own keys, which are not stored on GitHub. GitHub sees your IP address when the app checks. To turn the checks off, click the version number at the bottom right.

### First start

Choose a passphrase. It protects your keys on this device and **cannot be recovered**. Then create a room, or join one with an invite file and its 12 words. See [Sending an invite safely](#sending-an-invite-safely).

### Sending an invite safely

An invite has two parts:

- **The invite file** (`.cohort`) is encrypted with a key derived from the 12 words. Without the words it is unreadable, so you can send it openly, for example by email or chat.
- **The 12 words** unlock the file. Send them **another way**, such as a phone call, a text message, or in person.

Someone who intercepts only one of the two cannot use the invite. The words are chosen at random and carry 128 bits of entropy, so they cannot realistically be guessed.

Never send both parts through the same channel. Anyone who has both can join the room in the recipient's place, as long as the invite is unused and has not expired.

## Run a relay replica on a Linux server

A replica with a public address makes a room more reliable:

- it keeps an encrypted copy of the files available while other members are offline;
- it relays connections between members that cannot reach each other directly;
- it accepts HTTPS (WebSocket over TLS), for members on networks that block everything else.

It relays only for members of its rooms.

### 1. Open the ports

This guide uses port 443 for both transports:

| Port | Used for |
|------|----------|
| **UDP 443** | QUIC, the fastest transport |
| **TCP 443** | HTTPS / WebSocket |

Allow both in the server's firewall, and in the cloud provider's firewall if there is one. With `ufw`:

```sh
sudo ufw allow 443/udp
sudo ufw allow 443/tcp
```

If the server is behind a router, forward both ports to it. The external and internal port **must be the same number**, because Cohort announces the port it listens on.

If 443 is taken, for example by a web server, use another port such as 8443 in all steps. Members on networks that only allow HTTPS may then be unable to connect.

### 2. Install the CLI

```sh
tar -xzf cohort-cli-<version>-linux-x86_64.tar.gz
sudo install -m 755 cohort /usr/local/bin/cohort
```

Create a user for the service, and a file with a passphrase of your choice for the server's keys:

```sh
sudo useradd --system --create-home --home-dir /var/lib/cohort --shell /usr/sbin/nologin cohort
sudo install -m 600 /dev/null /etc/cohort.env
sudoedit /etc/cohort.env
```

The file has one line:

```
COHORT_PASSPHRASE="a long random passphrase"
```

The commands below need that passphrase and must run as the `cohort` user. This shell function takes care of both:

```sh
cohortd() { sudo systemd-run --quiet --pipe --wait --collect --uid=cohort \
  -p EnvironmentFile=/etc/cohort.env /usr/local/bin/cohort --data /var/lib/cohort/data "$@"; }

cohortd init
```

### 3. Join the room as a replica

An admin or owner opens the room in the app, clicks **Invite…**, and chooses the role **replica**. Copy the invite file to the server. It is encrypted, but [keep the 12 words separate](#sending-an-invite-safely). Then join with the 12 words:

```sh
sudo install -m 600 -o cohort invite.cohort /var/lib/cohort/invite.cohort
cohortd join /var/lib/cohort/invite.cohort "word1 word2 … word12" --name relay
```

This prints the **room ID**, a long hexadecimal string. Use the ID in the following commands: a replica cannot read the room's name, so it is only shown as `Room <start of the ID>` after joining.

### 4. Set the address and ports

```sh
cohortd config --host 203.0.113.7
cohortd config <room ID> --port 443 --https-port 443
```

`--host` is the server's public IP address, or the router's if the ports are forwarded. It is given to the room's members and also turns on relaying. A DNS name works too and suits an address that changes, but it is only used for HTTPS connections.

`--port` is the QUIC port (UDP) and `--https-port` the HTTPS port (TCP). If the two numbers differ, Cohort also accepts plain TCP on `--port`.

No certificate is needed. Cohort creates a self-signed one and secures the connection itself, inside TLS. To use a real certificate, for example because a firewall rejects self-signed ones, add `--tls-cert FILE --tls-key FILE` to the `run` command below.

### 5. Run it as a service

Create `/etc/systemd/system/cohort.service`:

```ini
[Unit]
Description=Cohort relay replica
Wants=network-online.target
After=network-online.target

[Service]
User=cohort
EnvironmentFile=/etc/cohort.env
ExecStart=/usr/local/bin/cohort --data /var/lib/cohort/data run --no-mdns --no-upnp --status 60
# Allows ports below 1024 without running as root.
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/cohort
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now cohort
journalctl -u cohort -f
```

The first lines of the log show the server's peer ID for the room (`12D3KooW…`). The room is `PENDING` until the server has reached a member, so keep the app of the person who invited it running. After that, `members=` shows the number of members and `peers=` how many are connected. A replica always reports `local=0/0 files`, because it cannot read the file list. The encrypted data is in `/var/lib/cohort/data/rooms`.

### If the room stays pending

The server first has to reach the inviter, which fails if the inviter is behind a router or firewall. Let the inviter connect to the server instead. In the app, open **Network** and add the server under **Extra relays**, with the peer ID from the log:

```
/ip4/203.0.113.7/udp/443/quic-v1/p2p/12D3KooW…
```

Or over HTTPS:

```
/ip4/203.0.113.7/tcp/443/tls/ws/p2p/12D3KooW…
```

Other members do not need this. They learn the server's address from the room, and it is included in new invites.

### Good to know

- **Several rooms:** a server can serve several rooms, but each needs its own ports. Run `cohortd config <room ID> --port … --https-port …` for each.
- **One process at a time:** stop the service (`sudo systemctl stop cohort`) before running `cohortd` commands, and start it again afterwards.
- **Updating:** replace `/usr/local/bin/cohort` and restart the service.
- **All options:** run `cohort --help`.

## Publishing a release (maintainers)

Releases are built by GitHub Actions but signed on the maintainer's computer. Installed apps only accept signed releases. The tool runs on Linux and needs Rust, `git` and the [GitHub CLI](https://cli.github.com) (`gh auth login`).

**Once:** create the signing keys.

```sh
tools/release.sh keygen
```

This writes the encrypted private keys to `release-keys/cohort-release.key`, which git ignores, and the public keys to `crates/cohort-update/keys/`. **Back up the private key file, and keep its passphrase somewhere else.** If you lose either, installed apps can never update automatically again. Test the backup with `tools/release.sh check-keys /path/to/backup`, then commit the public keys.

**For each release:**

```sh
tools/release.sh prepare 0.3.0   # set the version, commit, tag and push
# wait for the build on GitHub, which creates a draft release;
# edit its notes there if you like: users see them in the app
tools/release.sh publish 0.3.0   # download, sign and publish
```

A version with a suffix, such as `0.3.0-beta.1`, becomes a pre-release, which the app does not offer.

## License

[MIT](LICENSE)
