# RSniffer

A network packet sniffer written in Rust, implemented **twice**: once in userspace on top of libpcap, and once **in the Linux kernel with eBPF/XDP**, using [Aya](https://aya-rs.dev).

| | [`pcap/`](pcap): libpcap sniffer | [`ebpf/`](ebpf): eBPF/XDP sniffer |
|---|---|---|
| Where packets are inspected | Userspace, after the kernel copies each frame | In the kernel, at the XDP hook in the NIC driver |
| Where filtering happens | Userspace, on parsed headers | In the kernel, before anything reaches userspace |
| Kernel → user transport | libpcap packet socket | BPF ring buffer of fixed-size `#[repr(C)]` events |
| Output | Full L2–L4 breakdown (MACs, IPv4 header, TCP/UDP fields, service) | Compact L3/L4 summary per packet (IPs, ports, TCP flags, size, timestamp) |
| Platforms | Linux, macOS, Windows (Npcap) | Linux only |

## Repository layout

```
pcap/            libpcap-based sniffer (binary: rsniffer-pcap)
ebpf/
  kernel/        XDP program, compiled to BPF bytecode (no_std)
  user/          userspace loader and event reader (binary: rsniffer-xdp)
  common/        #[repr(C)] types shared across the kernel/user boundary
docs/            reference material
```

All crates live in one Cargo workspace.

## eBPF/XDP sniffer

```mermaid
flowchart LR
    NIC[NIC driver] -->|every frame| XDP["XDP program<br/>ebpf/kernel"]
    XDP -->|parse Eth/IPv4/TCP/UDP<br/>apply filter| RB[(RingBuf<br/>PACKET_EVENTS)]
    XDP -->|XDP_PASS| Stack[Kernel network stack]
    CLI["rsniffer-xdp<br/>ebpf/user"] -->|write once at startup| CFG[(Array<br/>FILTER_CONFIG)]
    CFG --> XDP
    RB -->|PacketEvent| CLI
```

- **The kernel program** (`ebpf/kernel`) runs for every frame on the interface. It bounds-checks each header against `data_end` so the BPF verifier accepts it, parses Ethernet → IPv4 → TCP/UDP, and checks the packet against the `FILTER_CONFIG` map. Matching packets become a fixed-size `PacketEvent` that is written straight into a 1 MiB `RingBuf`, which userspace reads through shared memory. The program always returns `XDP_PASS`, so it observes traffic and never drops it.
- **The userspace program** (`ebpf/user`) loads the BPF object embedded at build time, writes the CLI filters into `FILTER_CONFIG`, attaches the program to an interface, and drains the ring buffer on a Tokio loop until Ctrl-C.
- **The shared types** (`ebpf/common`) are `no_std`, `#[repr(C)]` structs used on both sides, so the kernel and userspace agree on memory layout.

### Prerequisites

- Linux kernel 5.8+ (BPF ring buffer)
- Stable and nightly Rust: `rustup toolchain install nightly --component rust-src`
- `bpf-linker`: `cargo install bpf-linker`

### Run

```bash
cargo run --release -p rsniffer-xdp --config 'target."cfg(all())".runner="sudo -E"' -- --iface wlp4s0
```

Filters (all optional): `--src-ip`, `--dst-ip`, `--src-port`, `--dst-port`, `--protocol tcp|udp|icmp`, `--min-size`, `--max-size`.

If attaching fails, the error suggests switching to `XdpFlags::SKB_MODE` (generic XDP) for drivers without native XDP support. See [`ebpf/README.md`](ebpf/README.md) for cross-compiling.

### Example output

Captured on a Wi-Fi interface at the start of an HTTPS connection (`Timestamp` is `bpf_ktime_get_ns`, nanoseconds since boot):

```
eBPF packet sniffer started on interface wlp4s0
=== Packet 1 ===
TCP: 203.0.113.47:443 → 192.168.1.23:45624
Flags: [SYN, ACK]
Service: HTTPS
Size: 60 bytes
Timestamp: 64107338154930

=== Packet 2 ===
TCP: 203.0.113.47:443 → 192.168.1.23:45624
Flags: [ACK]
Service: HTTPS
Size: 52 bytes
Timestamp: 64107403756091

=== Packet 3 ===
TCP: 203.0.113.47:443 → 192.168.1.23:45624
Flags: [ACK]
Service: HTTPS
Size: 1440 bytes
Timestamp: 64107403763033
```

## libpcap sniffer

Captures from an interface you pick interactively and prints a full protocol breakdown of each matching packet.

### Prerequisites

- Rust (stable)
- libpcap development headers (`libpcap-dev` / `libpcap`), or the [Npcap](https://npcap.com/) SDK on Windows

### Build and run

```bash
cargo build --release          # builds rsniffer-pcap (the eBPF crates are opt-in, see above)
sudo ./target/release/rsniffer-pcap
```

On Linux you can grant capabilities once per build instead of using `sudo`:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip target/release/rsniffer-pcap
./target/release/rsniffer-pcap
```

### Options

```
Usage: rsniffer-pcap [OPTIONS]

Options:
  -i, --src-ip <SRC_IP>                      Source IP
  -d, --dst-ip <DST_IP>                      Destination IP
  -s, --port-source <PORT_SOURCE>            Source Port
  -p, --port-destination <PORT_DESTINATION>  Destination Port
  -r, --protocol <PROTOCOL>                  Protocol Used for data transportation (tcp, udp, icmp, igmp, esp)
  -m, --min-pack-size <MIN_PACK_SIZE>        Minimum Packet Size
  -x, --max-pack-size <MAX_PACK_SIZE>        Maximum Packet Size
  -o, --output <OUTPUT>                      Also append matched packets as text to this file
  -h, --help                                 Print help
  -V, --version                              Print version
```

### Example output

```
Device Number 0: "wlan0"
Device Number 1: "eth0"
Device Number 2: "lo"
Choose an Interface (0-2): 0

=== Packet 1 ===
Total Length: 66 bytes
🔗 Ethernet:
   Destination MAC: f4:c8:8a:18:3b:25
   Source MAC:      aa:7a:43:d8:07:10
   EtherType:       (Ipv4)
🌐 IPv4 Header:
   Header Length:   20 bytes
   Total Length:    52 bytes
   Protocol:        TCP
   Source IP:       37.202.225.217
   Destination IP:  192.168.43.190
🔀 TCP Header:
  TCP Header Length: 20
   37.202.225.217:1080 → 192.168.43.190:43370
   Sequence:        934834425
   Acknowledgment:  4165567737
   Flags:           24 (PSH, ACK)
   Window Size:     4853
   Service:         Unknown (43370)
```

### Supported protocols

- **Layer 2:** Ethernet (ARP and VLAN detected)
- **Layer 3:** IPv4 (ICMP detected; IPv6 detected but not parsed)
- **Layer 4:** TCP (with flag decoding) and UDP
- **Services:** identified by well-known port (HTTP, HTTPS, SSH, DNS, SMTP, POP3, IMAP, and more)

The comments in `pcap/src/types.rs` walk through the Ethernet, IPv4 and TCP/UDP header layouts field by field.

## Development

```bash
cargo test                     # unit tests (libpcap sniffer)
cargo clippy
cargo build -p rsniffer-xdp    # eBPF sniffer; needs nightly + bpf-linker
```

## Troubleshooting

- **"Operation not permitted" / "CAP_NET_RAW may be required":** run with `sudo` or set capabilities as shown above.
- **No interfaces listed:** check `ip link show` (Linux) or `ifconfig` (macOS/BSD).
- **Build fails linking pcap:** install the libpcap development headers (Npcap SDK on Windows).

## Roadmap

- IPv6 parsing
- More application-layer protocols
- Export to PCAP format
- Per-flow statistics aggregated in a BPF map

## License

The libpcap sniffer is licensed under the [GPL-3.0](LICENSE). The eBPF crates carry their own licenses; see [`ebpf/README.md`](ebpf/README.md#license).

## Disclaimer

This tool is for educational and network troubleshooting purposes. Make sure you have authorization before capturing traffic on any network you don't own.
