<p align="center"><img src="docs/assets/cover.svg" alt="XDPFW — Linux XDP/eBPF firewall and traffic observability" width="100%"></p>

<p align="center"><a href="README.md">Türkçe</a> · <a href="#overview">Overview</a> · <a href="#offline-panel-preview">Panel preview</a> · <a href="#quick-start">Quick start</a> · <a href="#performance">Performance</a> · <a href="docs/README.md">Documentation</a></p>

## Overview

**XDPFW** is a C/eBPF research project for ingress IPv4 packet filtering and network observability at Linux's Express Data Path (XDP). It evaluates packets before they proceed through the ordinary networking stack. A libbpf-based CLI manages pinned BPF maps, while a local, read-only web panel displays counters, rules, top talkers and drop events.

This is a **lab prototype**, not a production-ready stateful firewall or a certified DDoS defense.

| Filtering | Observability | Operations |
| :--- | :--- | :--- |
| Source/destination IPv4 CIDR | Protocol and packet counters | Turkish/English CLI |
| TCP/UDP ports and ranges | Rule hit counts, top talkers | BPF map pinning |
| Source IP + protocol + port | Live drop events (ring buffer/SSE) | Rule-file reload |
| Per-IP token bucket | 60-s traffic chart | systemd, JSON Lines, logrotate |
| Blacklist / whitelist modes | Local read-only panel | Make, clang, bpftool |

## Architecture and panel

<img src="docs/assets/architecture.svg" alt="Ingress packet processing and monitoring architecture" width="100%">

The kernel program evaluates the applicable policy and returns XDP_PASS or XDP_DROP. Userspace manages pinned maps and consumes drop events. In whitelist mode, non-listed IPv4 sources are dropped; ARP and non-IPv4 frames pass. Rate, destination and port filters operate in blacklist mode.

<img src="docs/assets/panel-overview.svg" alt="Illustrative dashboard reconstructed with synthetic example data" width="100%">

*Illustrative reconstruction of the presentation interface. Addresses and counters are synthetic examples; no internal network traffic data is used. The current repository's runtime panel is visually different from the presentation design.*

## Offline panel preview

Explore the existing web interface without Linux, root privileges or network configuration. With Python 3:

```bash
git clone https://github.com/ozenesatt/xdpfw.git
cd xdpfw
python3 scripts/preview_panel.py
```

Open the generated `xdpfw-panel-preview.html` in a browser. The existing panel HTML is reused with explicitly synthetic counters and event records. It does not read network traffic, load eBPF or modify firewall rules. On Windows, use `py -3 scripts/preview_panel.py` if Python 3 is installed.

For the real application, follow the Linux lab setup below. [Panel and API](docs/panel.md) · [Validation plan](docs/test.md)

## Quick start

> [!WARNING]
> Use only an authorized disposable Linux test VM. Never run the demo or benchmark scripts on a production host or over a management interface. The comparison script flushes the INPUT chain. Review existing interface names, XDP attachments and pin paths first.

Target requirements: Linux kernel 5.15+ with BTF, clang/LLVM, libbpf 1.0+, bpftool, GCC (or compatible compiler), make. Compatibility across every kernel distribution and NIC has not been independently verified.

```bash
git clone https://github.com/ozenesatt/xdpfw.git
cd xdpfw
sudo apt install clang llvm libbpf-dev libelf-dev zlib1g-dev \
  bpftool gcc make iproute2 ethtool iputils-ping
ls /sys/kernel/btf/vmlinux
make
```

On a fresh test VM, first ensure `xdptest`, `veth0`, `veth1` and `/sys/fs/bpf/xdpfw` are unused.

```bash
sudo ./scripts/testenv.sh up
sudo ./xdpfw load veth0
sudo ./xdpfw block-ip 10.10.0.2
sudo ./xdpfw list
sudo ./xdpfw stats
```

In another terminal, start `sudo ./xdpfw serve` and visit [127.0.0.1:8080](http://127.0.0.1:8080). Stop the panel and stats processes with Ctrl+C when finished. Detach with `sudo ./xdpfw unload veth0` and remove only the test namespace using `sudo ./scripts/testenv.sh down`. Pinned maps persist after unload; do not remove shared pins while another instance is running.

All filtering commands have Turkish and English aliases. The rule file currently supports only `block ip` and `block port`; reload clears these two maps before parsing and is not atomic. Switching modes reinterprets the existing source IP map, so prepare the policy carefully.

Full reference (Turkish): [operation and lab guide](docs/kullanim.md), [architecture](docs/mimari.md).

## Performance

<img src="docs/assets/benchmark.svg" alt="Previously recorded lab throughput measurements" width="100%">

| Recorded experiment | PASS (pps) | DROP (pps) |
| :--- | ---: | ---: |
| Day 11 native XDP, 3 repeats | 289,035 | 454,610 |
| Day 26, no-rule PASS vs first-rule DROP | 272,888 | 414,985 |

Historical measurements used a Kali Linux VirtualBox VM (4 vCPU) with a virtual veth pair. DROP processed about 57% more packets per second in the Day 11 experiment; this does not establish a physical NIC, production throughput, or a universal performance advantage over iptables/nftables. Day 26 DROP is a single recorded run. See [raw results and limitations](docs/olcum.md).

## Scope and limitations

- IPv4 ingress, stateless; no IPv6/egress filtering, fragment handling or connection tracking.
- A 16-slot port range array; exact-source match for composite flows; limited map capacity and approximate LRU talker counts.
- Token bucket updates are not fully atomic. The ring buffer may lose events under pressure.
- Local read-only web UI, no production authentication or audit assurance.
- Experimental roadmap: IPv6, TC egress, connection state, SYN detection, temporary blocks, feeds and libxdp dispatcher.

## Repository

- [Kernel program](src/xdpfw.bpf.c) and [shared types](src/xdpfw.h)
- [CLI](src/xdpfw.c), [HTTP/SSE server](src/serve.c), [panel](src/panel.html)
- [Lab scripts](scripts/)
- [Documentation index](docs/README.md), [panel/API](docs/panel.md), [validation plan](docs/test.md)
- [Architecture](docs/mimari.md), [operations](docs/kullanim.md), [measurements](docs/olcum.md), [development log](docs/gunluk.md)
- [Contribution guide](CONTRIBUTING.md) and [security guidance](SECURITY.md)

Developed by **[Esat Özen](https://github.com/ozenesatt)**. Existing per-file SPDX notices remain in place. No new repository-wide license declaration is introduced without an explicit license decision.
