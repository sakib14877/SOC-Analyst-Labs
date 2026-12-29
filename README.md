# PCAP Investigation – TCP SYN Port Scan Analysis

## Project Overview
This lab demonstrates a basic network traffic investigation using Wireshark and TShark in Kali Linux.

The objective was to analyze a PCAP file, identify communicating hosts, inspect TCP traffic, and investigate potential port-scanning activity.

## Lab Environment
- **OS:** Kali Linux
- **Tools:** Wireshark, TShark
- **Evidence File:** BTLOPortScan.pcap
- **Analysis Type:** TCP SYN Port Scan Investigation

## Investigation Objectives
1. Examine PCAP file metadata.
2. Identify source and destination IP addresses.
3. Analyze network protocols and TCP conversations.
4. Identify TCP SYN connection attempts.
5. Investigate SYN-ACK and RST responses.
6. Assess possible port-scanning activity.

## Key Findings

| Indicator | Finding |
|---|---|
| Suspected source IP | `10.251.96.4` |
| Target IP | `10.251.96.5` |
| Unique TCP destination ports targeted | 1024 |
| SYN-ACK response ports | 22, 80 |
| Unique RST response ports | 1022 |
| Suspected activity | TCP SYN port scan |

## Investigation Commands

### 1. PCAP Metadata
```bash
capinfos evidence/BTLOPortScan.pcap
```

### 2. Protocol Hierarchy
```bash
tshark -r evidence/BTLOPortScan.pcap -q -z io,phs
```

### 3. Source IP Statistics
```bash
tshark -r evidence/BTLOPortScan.pcap -T fields -e ip.src | sort | uniq -c | sort -nr
```

### 4. Identify SYN Packets
```bash
tshark -r evidence/BTLOPortScan.pcap \
-Y "ip.src == 10.251.96.4 && ip.dst == 10.251.96.5 && tcp.flags.syn == 1 && tcp.flags.ack == 0" \
-T fields -e tcp.dstport | sort -nu | wc -l
```

### 5. Identify SYN-ACK Responses
```bash
tshark -r evidence/BTLOPortScan.pcap \
-Y "ip.src == 10.251.96.5 && ip.dst == 10.251.96.4 && tcp.flags.syn == 1 && tcp.flags.ack == 1" \
-T fields -e tcp.srcport | sort -nu
```

### 6. Identify RST Responses
```bash
tshark -r evidence/BTLOPortScan.pcap \
-Y "ip.src == 10.251.96.5 && ip.dst == 10.251.96.4 && tcp.flags.reset == 1" \
-T fields -e tcp.srcport | sort -nu | wc -l
```

## SOC Analyst Assessment

The observed traffic is consistent with TCP SYN port-scanning activity from `10.251.96.4` toward `10.251.96.5`.

The target returned SYN-ACK responses on ports 22 (SSH) and 80 (HTTP), while RST responses were observed from 1022 unique source ports.

Further investigation should determine whether the scanning activity was authorized and whether subsequent connections targeted the discovered services.

## Recommendations
- Investigate the source host.
- Review firewall and endpoint security logs.
- Verify whether the scan was authorized.
- Monitor subsequent connections to discovered services.
- Document suspicious network activity.

## Repository Structure
```text
PCAP-Investigation/
├── evidence/
├── notes/
├── screenshots/
└── README.md
```

## Skills Demonstrated
- PCAP Analysis
- Network Traffic Investigation
- TCP/IP Fundamentals
- TShark Command-Line Analysis
- Port Scan Detection
- SOC Investigation Documentation
