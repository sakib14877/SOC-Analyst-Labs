# PCAP Investigation – Port Scan, Web Shell & Reverse Shell Analysis

## 1. Project Overview

This lab demonstrates a network traffic investigation using Wireshark and TShark in Kali Linux.

The investigation focuses on identifying suspicious network activity, analyzing TCP SYN port-scanning behavior, detecting reconnaissance tools, investigating a malicious PHP file upload, and identifying reverse shell activity.

The analysis was performed using the provided `BTLOPortScan.pcap` evidence file.

## 2. Lab Environment

| Component | Details |
|---|---|
| Operating System | Kali Linux |
| Analysis Tools | Wireshark, TShark |
| Evidence File | BTLOPortScan.pcap |
| Analysis Type | Network Traffic & Security Investigation |
| Investigation Focus | Port Scan, Web Shell, Reverse Shell |

## 3. Investigation Objectives

1. Examine PCAP metadata and protocol information.
2. Identify source and destination IP addresses.
3. Analyze TCP conversations and connection attempts.
4. Detect potential TCP SYN port-scanning activity.
5. Identify reconnaissance tools through HTTP User-Agent headers.
6. Investigate suspicious PHP file upload activity.
7. Identify web shell command execution.
8. Detect reverse shell connection attempts.
9. Document findings from a SOC Analyst perspective.

## 4. Key Findings

### 4.1 Network Scan Analysis

| Indicator | Finding |
|---|---|
| Suspected source IP | `10.251.96.4` |
| Target IP | `10.251.96.5` |
| Unique TCP destination ports targeted | 1024 |
| SYN-ACK response ports | 22, 80 |
| Unique RST response ports | 1022 |
| Suspected activity | TCP SYN port scan |

### 4.2 Reconnaissance Tools

HTTP User-Agent analysis identified the following tools:

| Tool | Version | Purpose |
|---|---|---|
| SQLmap | 1.4.7 | Automated SQL injection testing |
| Gobuster | 3.0.1 | Web directory and file discovery |

Firefox 68.0 was also observed as a browser User-Agent.

### 4.3 Web Shell Upload Analysis

| Indicator | Finding |
|---|---|
| Upload endpoint | `/upload.php` |
| HTTP method | POST |
| Content type | multipart/form-data |
| Uploaded PHP file | `dbfunctions.php` |
| File location | `/uploads/dbfunctions.php` |
| Command parameter | `cmd` |

**Packet evidence:**

- Frame 16102: `POST /upload.php`
- Frame 16121: `GET /uploads/dbfunctions.php`
- Frame 16134: `GET /uploads/dbfunctions.php?cmd=id`
- Frame 16144: `GET /uploads/dbfunctions.php?cmd=whoami`

These requests indicate that the uploaded PHP file was subsequently accessed with command parameters.

### 4.4 Command Execution Analysis

The following commands were observed in HTTP requests:

| Command | Purpose |
|---|---|
| `id` | Displays user and group identity information |
| `whoami` | Displays the current user |

The first observed command was `id`.

### 4.5 Reverse Shell Analysis

Frame 16201 contained a URL-encoded Python command that attempted to establish an outbound TCP connection.

| Indicator | Finding |
|---|---|
| Shell type | Reverse shell |
| Protocol | TCP |
| Destination IP | `10.251.96.4` |
| Destination port | `4422` |
| Observed mechanism | Python socket connection |

The request indicates an attempt by the target to connect back to the suspected attacker.

A completed reverse shell session should be confirmed by examining the corresponding TCP conversation and connection responses.

## 5. Investigation Commands

### 5.1 PCAP Metadata

```bash
capinfos evidence/BTLOPortScan.pcap
```

### 5.2 Protocol Hierarchy

```bash
tshark -r evidence/BTLOPortScan.pcap -q -z io,phs
```

### 5.3 Source IP Statistics

```bash
tshark -r evidence/BTLOPortScan.pcap -T fields -e ip.src | sort | uniq -c | sort -nr
```

### 5.4 Identify SYN Packets

```bash
tshark -r evidence/BTLOPortScan.pcap \
-Y "ip.src == 10.251.96.4 && ip.dst == 10.251.96.5 && tcp.flags.syn == 1 && tcp.flags.ack == 0" \
-T fields -e tcp.dstport | sort -nu | wc -l
```

### 5.5 Identify SYN-ACK Responses

```bash
tshark -r evidence/BTLOPortScan.pcap \
-Y "ip.src == 10.251.96.5 && ip.dst == 10.251.96.4 && tcp.flags.syn == 1 && tcp.flags.ack == 1" \
-T fields -e tcp.srcport | sort -nu
```

### 5.6 Identify RST Responses

```bash
tshark -r evidence/BTLOPortScan.pcap \
-Y "ip.src == 10.251.96.5 && ip.dst == 10.251.96.4 && tcp.flags.reset == 1" \
-T fields -e tcp.srcport | sort -nu | wc -l
```

### 5.7 Identify HTTP User-Agent Strings

```bash
tshark -r evidence/BTLOPortScan.pcap \
-Y 'http.request && ip.src == 10.251.96.4' \
-T fields -e http.user_agent | sort -u
```

### 5.8 Identify Suspicious HTTP Requests

```bash
tshark -r evidence/BTLOPortScan.pcap \
-Y 'ip.src == 10.251.96.4 && http.request' \
-T fields -e frame.number -e tcp.stream -e http.request.method -e http.request.uri
```

### 5.9 Investigate Web Shell Requests

```bash
tshark -r evidence/BTLOPortScan.pcap \
-Y 'http.request.uri contains "dbfunctions.php"' \
-T fields -e frame.number -e tcp.stream -e http.request.uri
```

### 5.10 Follow TCP Stream

In Wireshark:

1. Select the relevant packet.
2. Right-click the packet.
3. Select Follow → TCP Stream.
4. Set the display format to ASCII.
5. Inspect the HTTP request and response.

Relevant TCP streams observed:

| TCP Stream | Investigation |
|---|---|
| 1100 | SQLmap request |
| 1270 | PHP file upload |
| 1276 | Reverse shell command request |

## 6. SOC Analyst Assessment

The investigation identified multiple stages of suspicious activity involving the target host `10.251.96.5`.

The observed activity included:

1. TCP SYN port-scanning behavior from `10.251.96.4`.
2. Reconnaissance activity involving SQLmap and Gobuster.
3. A suspicious PHP file upload through `/upload.php`.
4. Subsequent access to `/uploads/dbfunctions.php`.
5. Command execution attempts through the `cmd` parameter.
6. A Python-based reverse shell connection attempt toward `10.251.96.4:4422`.

The combined evidence is consistent with a multi-stage web application compromise attempt.

Further investigation is necessary to confirm successful exploitation and whether the reverse shell connection was fully established.

## 7. Recommendations

- Investigate the suspected source host and target host.
- Review Apache access and error logs.
- Inspect uploaded files and web server directories.
- Check for unauthorized PHP scripts.
- Review firewall and endpoint security logs.
- Investigate outbound TCP connections to port 4422.
- Restrict unnecessary outbound network connections.
- Apply secure file-upload validation and access controls.
- Monitor web application activity for suspicious command execution.

## 8. Repository Structure

```text
PCAP-Investigation/
├── evidence/
│   └── BTLOPortScan.pcap
├── notes/
│   └── investigation-findings.txt
├── screenshots/
│   ├── syn-scan-analysis.png
│   ├── http-user-agents.png
│   ├── web-shell-upload.png
│   └── reverse-shell-analysis.png
└── README.md
```

**Note:** The PCAP evidence file may be excluded from a public repository if its redistribution is not permitted. Screenshots and sanitized investigation notes can be used as supporting evidence.

## 9. Skills Demonstrated

- PCAP Analysis
- Network Traffic Investigation
- TCP/IP Fundamentals
- TCP SYN Scan Detection
- Wireshark and TShark
- HTTP Traffic Analysis
- User-Agent Investigation
- SQLmap and Gobuster Identification
- Web Shell Detection
- Command Execution Analysis
- Reverse Shell Detection
- SOC Investigation Documentation

## 10. Conclusion

This investigation demonstrates how network traffic analysis can help a SOC Analyst identify suspicious activities across different stages of a potential cyberattack.

By examining packet-level evidence, HTTP requests, TCP streams, and suspicious outbound connections, the investigation identified port-scanning behavior, reconnaissance tools, web shell activity, command execution attempts, and a reverse shell connection attempt.

The lab provided practical experience in network-based threat detection and incident investigation.
