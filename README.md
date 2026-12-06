# netprobe

A clean terminal UI for nmap, so you can scan networks without memorizing flags.

## Overview

netprobe lets you pick a target and a scan profile from a menu, then shows the hosts nmap finds in a live table. It is for anyone who scans networks now and then and doesn't want to look up nmap options every time. It runs the system `nmap` binary and ships as a single static Go binary.

## Features

* **Subnet picker**: choose one of the networks your machine is on, or type an IP, range, CIDR or hostname.
* **Scan profiles**: host discovery, quick, standard, all TCP ports, deep (OS, versions, scripts), and common UDP ports.
* **Custom ports**: scan specific ports or ranges with any port-scanning profile.
* **Skip ping**: treat hosts as up (`-Pn`) for devices that block ping, such as Windows machines.
* **Command preview**: shows the exact nmap command, so you can learn the flags or reuse them.
* **Live results**: hosts appear as nmap finds them, with a progress bar and time estimate that give way to the host count on narrow terminals.
* **Host details**: ports, services, versions, OS guesses, MAC vendor, and script output.
* **Probe a host**: jump from a subnet sweep to a deeper scan of one device, then back.
* **Rescan and compare**: run a scan again and see which hosts appeared or disappeared.
* **Copy to clipboard**: a host's details or IP, or the whole host list as tab-separated text.
* **Clear errors**: nmap's warnings are shown, so a typo in a hostname is an error, not an empty result.
* **Vim-style controls**: normal and insert modes, `hjkl`, `gg`/`G`, `/` search, `yy`, and `:q`.
* **Automatic sudo**: asks for your password once at startup; only nmap runs as root.
* **Single binary**: pure Go, no CGO, no runtime files.

## Installation

### Requirements

* Go 1.27.2 or later
* Make
* nmap
* sudo (unless you run netprobe as root)
* For copying: `wl-clipboard` on Wayland, or `xclip` or `xsel` on X11. Without one, netprobe asks the terminal to copy (OSC 52), which many terminals and tmux do not allow by default.

### Build

```sh
git clone https://github.com/grunclepug/netprobe.git
cd netprobe
make build
sudo make install
```

## Usage

```sh
netprobe                  # pick a subnet or target in the UI
netprobe 10.0.0.0/24      # start with a custom target filled in
```

netprobe asks for your sudo password before the UI opens. Pick a target and profile, then press `enter` to scan. The controls are vim-like: netprobe starts in normal mode, `i` edits a field, and `esc` returns to normal mode. Press `?` in the app for the full key list.

| Key                | Action                                               |
|--------------------|------------------------------------------------------|
| `j` / `k`          | Move down / up                                       |
| `gg` / `G`         | First / last item                                    |
| `tab` / `shift+tab`| Setup: next / previous section                       |
| `i`                | Setup: edit the target or ports field (insert mode)  |
| `dd`               | Setup: clear the field                               |
| `space`            | Setup: toggle skip ping (`-Pn`)                      |
| `enter`            | Start the scan; open host details                    |
| `l` / `h`          | Open host details / go back                          |
| `/text`            | Search hosts (smartcase)                             |
| `n` / `N`          | Next / previous search match                         |
| `p`                | Probe the selected host with a deeper scan           |
| `r`                | Run the same scan again, marking new and gone hosts  |
| `s`                | New scan                                             |
| `yy`               | Copy the host's details                              |
| `Y`                | Copy the host's IP                                   |
| `:%y+`             | Copy the host list (or, in details, the host)        |
| `esc`              | Leave insert mode, cancel a running scan, or go back |
| `?`                | Show all keys                                        |
| `q` / `:q`         | Quit                                                 |
| `ctrl+c`           | Quit from any mode                                   |

### Configuration

| Variable | Flag       | Default | Description                     |
|----------|------------|---------|---------------------------------|
|          | `-nmap`    | `nmap`  | Path to the nmap binary         |
|          | `-version` |         | Print the version and exit      |
|          | `[target]` |         | Pre-fill a custom target        |

## Scan profiles

| Profile        | nmap flags            | Use it for                                      |
|----------------|-----------------------|-------------------------------------------------|
| Discover hosts | `-sn -T4`             | Seeing which devices are on a subnet            |
| Quick ports    | `-T4 -F`              | The top 100 TCP ports                           |
| Standard       | `-T4 -sV`             | The top 1000 TCP ports with service versions    |
| All TCP ports  | `-T4 -p-`             | Every TCP port; slow on large ranges            |
| Deep           | `-T4 -A`              | OS detection, versions, scripts, traceroute     |
| UDP common     | `-T4 -sU --top-ports 50` | DNS, DHCP, SNMP and other common UDP services |

A custom port list replaces the profile's default ports with `-p`.

## Rescans

Press `r` on finished results to run the same scan again. netprobe compares the new run with the old one: new hosts are marked `+`, and hosts that disappeared stay in the table marked `-`, so you can still open their last known details.

## Privileges

nmap needs root for MAC address lookup, OS detection, UDP scans, and SYN scans. When you start netprobe as a normal user, it runs `sudo -v` once to cache your credentials, and exits if that fails. The UI itself keeps running as you; each scan runs `sudo -n nmap ...`, letting sudo find nmap through its `secure_path` (unless you pass `-nmap`). If the sudo session expires, netprobe asks for your password again before the next scan.

## Development

* `make run`: run from source (pass a target with `make run ARGS=10.0.0.0/24`).
* `make test`: run the tests.
* `make lint`: run `go vet` and staticcheck.
* `make build`: build `bin/netprobe`.
* `make clean`: remove build output.

## Contributing

Fork the repository and open a pull request.

## License

MIT. See [LICENSE](LICENSE).

## Author

Chad Humphries | [Website](https://grunclepug.com/) | [GitHub](https://github.com/GrunclePug) | [More projects](https://github.com/GrunclePug?tab=repositories)
