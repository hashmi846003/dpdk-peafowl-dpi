# ndpi-anomaly-detector

A C-based network monitor that uses `nDPI` for Layer 7 protocol detection and a lightweight anomaly engine for real-time threat scoring across the packet path.

It supports:

1. Offline replay from a `.pcap`
2. Live capture from an interface with `libpcap`
3. Bidirectional flow tracking (`send` and `receive` directions for the same flow)
4. Layer-tagged alerting across `L1`, `L2`, `L3`, `L4`, and `L7`

## Why nDPI

This project now uses `nDPI` instead of Peafowl because `nDPI` is more widely deployed, actively maintained, and has stronger examples for stateful real-time protocol classification.

## Detection model

Each flow keeps:

- Directional packet/byte counters
- nDPI flow state
- Rolling anomaly score
- Layer mask showing where the suspicious behavior was observed

The detector raises an `ALERT` when a flow crosses `--alert-threshold`.

It can emit:

- human-readable alerts by default
- line-delimited JSON with `--json`

## Layer coverage

The engine uses direct evidence where available and heuristics where raw capture cannot see the actual physical medium:

- `L1`: wire-timing proxy signals such as microbursts and abnormal inter-arrival timing
- `L2`: broadcast or multicast heavy traffic, unusual EtherTypes
- `L3`: TTL anomalies, fragmentation, same source/destination tuple behavior
- `L4`: SYN-heavy behavior, TCP null/Xmas scan patterns, large UDP payloads
- `L7`: nDPI application classification, persistent unknown applications, suspicious remote-admin protocols, DNS tunneling-like payloads

To reduce false positives, the detector suppresses the generic `persistent_unknown_application` signal for bidirectional encrypted web-like TCP flows on ports such as `443` and `8443`.

Important:

- True physical-layer telemetry is not available from ordinary Ethernet packet capture alone.
- The `L1` score in this project is therefore a wire-timing proxy, not radio/signal-level telemetry.

## Requirements

1. `nDPI` headers and library (`ndpi_api.h`, `libndpi`)
2. `libpcap` development files (`pcap.h`)
3. Linux with Ethernet capture access

## Build

Edit `Makefile` if your install paths differ:

- `NDPI_INC`
- `NDPI_LIBDIR`

Then build:

```bash
make
```

## Run on a pcap

```bash
./build/ndpi-anomaly-detector -p ./traffic.pcap --max-pkts 500 --print-every 25 --alert-threshold 60
```

JSON output:

```bash
./build/ndpi-anomaly-detector -p ./traffic.pcap --max-pkts 500 --alert-threshold 60 --json
```

## Run live on an interface

```bash
sudo ./build/ndpi-anomaly-detector -i eth0 --print-every 100 --alert-threshold 60
```

## Example output

```text
pkt=100 flow=7 proto=TLS score=14 dir=send a=10.0.0.5:54321 b=93.184.216.34:443 tx=6/4312B rx=5/3881B
ALERT flow=7 pkt=109 score=64 layers=L3|L4|L7 proto=Unknown a=10.0.0.5:54321 b=93.184.216.34:443 tx_pkts=11 rx_pkts=3 reason=persistent_unknown_application
Done: processed=500 mode=offline source=./traffic.pcap
```

JSON example:

```text
{"event":"alert","flow":7,"pkt":109,"score":64,"layers":"L3|L4|L7","proto":"Unknown","a":"10.0.0.5","a_port":54321,"b":"93.184.216.34","b_port":443,"tx_pkts":11,"rx_pkts":3,"reason":"persistent_unknown_application"}
{"event":"summary","processed":500,"mode":"offline","source":"./traffic.pcap"}
```

## Smoke test

```bash
make test TEST_PCAP=/path/to/sample.pcap
```

The smoke test verifies the binary runs and prints `Done: processed=...`.

# dpdk-peafowl-dpi
