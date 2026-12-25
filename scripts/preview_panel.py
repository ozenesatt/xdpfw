#!/usr/bin/env python3
"""Create a local, synthetic preview of the existing XDPFW web panel.

No sockets, elevated privileges, BPF maps, or system configuration are used.
"""
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PANEL = ROOT / "src" / "panel.html"

NOTICE = """<div role="status" style="border:1px solid #386488;background:#002C5F;
color:#fff;border-radius:8px;padding:12px 16px;margin-bottom:16px">
<strong>Çevrimdışı önizleme · Offline preview</strong> — Sentetik örnek veri /
synthetic data. Ağ trafiği okunmuyor, firewall çalıştırılmıyor.</div>"""

FIXTURE = r"""<script>
(() => {
  "use strict";
  const sample = {
    mode: "blacklist",
    stats: {total: 1240000, passed: 1210000, dropped: 30000,
      tcp: 744000, udp: 446400, icmp: 49600, other: 0,
      drop_ip: 15000, drop_port: 10000, drop_rate: 5000,
      drop_dst: 0, drop_range: 0, drop_flow: 0, drop_wl: 0},
    ips: [{cidr: "192.0.2.0/24", hits: 15000}],
    ports: [{proto: "tcp", port: 9999, hits: 10000}],
    talkers: [{ip: "192.0.2.10", packets: 310000},
      {ip: "198.51.100.20", packets: 248000},
      {ip: "203.0.113.30", packets: 186000}]
  };
  let tick = 0;
  // All counters are synthetic, changing deterministically on each poll.
  window.fetch = async (url) => {
    if (url !== "/api/stats") throw new Error("Offline preview: unsupported URL");
    const s = sample.stats;
    if (tick > 0) {
      const total = 800 + Math.round(130 * Math.sin(tick * 0.37));
      const dropped = 20 + Math.round(14 * (1 + Math.sin(tick * 0.67)));
      const tcp = Math.floor(total * 0.6), udp = Math.floor(total * 0.36);
      s.total += total; s.passed += total - dropped; s.dropped += dropped;
      s.tcp += tcp; s.udp += udp; s.icmp += total - tcp - udp;
      const ipDrop = Math.floor(dropped / 2), portDrop = Math.floor(dropped / 3);
      s.drop_ip += ipDrop; s.drop_port += portDrop;
      s.drop_rate += dropped - ipDrop - portDrop;
      sample.ips[0].hits = s.drop_ip; sample.ports[0].hits = s.drop_port;
      sample.talkers[0].packets += Math.floor(total / 4);
      sample.talkers[1].packets += Math.floor(total / 5);
      sample.talkers[2].packets += Math.floor(total / 6);
    }
    tick++;
    return {ok: true, json: async () => JSON.parse(JSON.stringify(sample))};
  };
  const events = [
    {src: "192.0.2.10", proto: "tcp", dport: 9999, reason: "ip"},
    {src: "198.51.100.20", proto: "tcp", dport: 9999, reason: "port"},
    {src: "203.0.113.30", proto: "udp", dport: 8000, reason: "hiz"}
  ];
  window.EventSource = class {
    constructor(url) {
      if (url !== "/api/events") throw new Error("Offline preview: unsupported URL");
      let i = 0;
      const emit = () => {
        const example = {...events[i % events.length], ts: 12345 + i * 2};
        i++;
        this.onmessage?.({data: JSON.stringify(example)});
      };
      this.start = setTimeout(() => {
        this.onopen?.();
        emit();
      }, 50);
      this.timer = setInterval(emit, 2000);
    }
    close() {
      clearTimeout(this.start);
      clearInterval(this.timer);
    }
  };
})();
</script>"""


def build_preview(source: str) -> str:
    """Insert the visible notice and fixture before the original panel UI."""
    if source.count("<body>") != 1 or source.count("</head>") != 1:
        raise ValueError("Panel markup changed; update preview integration.")
    # Prevent network traffic even if a future panel accidentally adds a request.
    policy = ('<meta http-equiv="Content-Security-Policy" content="'
              "default-src 'none'; script-src 'unsafe-inline'; "
              "style-src 'unsafe-inline'; img-src data:; connect-src 'none'\">")
    return (source.replace("</head>", policy + "\n</head>", 1)
            .replace("<body>", "<body>\n" + NOTICE + "\n" + FIXTURE, 1))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=Path("xdpfw-panel-preview.html"))
    args = parser.parse_args()
    rendered = build_preview(PANEL.read_text(encoding="utf-8"))
    try:
        with args.output.open("x", encoding="utf-8") as file:
            file.write(rendered)
    except FileExistsError:
        parser.error(f"Output exists, select a different path: {args.output}")
    print(f"Open in a browser (synthetic data only): {args.output.resolve()}")


if __name__ == "__main__":
    main()
