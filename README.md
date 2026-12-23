# netcheck

A small Rust tool that scans an internal network for risky open ports and gives each one a risk level and a short recommendation.

> Use it only on networks you own or have written permission to scan.

## Requirements

- Rust, from https://rustup.rs
- On Windows: Visual Studio Build Tools with **Desktop development with C++**, or use the GNU toolchain from inside the project folder:

```powershell
rustup toolchain install stable-x86_64-pc-windows-gnu
rustup override set stable-x86_64-pc-windows-gnu
```

## Usage

```powershell
cargo run --release -- 127.0.0.1        # this machine only
cargo run --release -- 192.168.1.0/24   # local network
```

Only private and loopback addresses are accepted, with prefixes from `/24` to `/32`.

## Scanned ports

| Port | Service | Risk |
|---|---|---|
| 21 | FTP | HIGH |
| 22 | SSH | LOW |
| 23 | Telnet | HIGH |
| 80 | HTTP | LOW |
| 104, 11112 | DICOM | MEDIUM |
| 135 | MS-RPC | MEDIUM |
| 139 | NetBIOS | MEDIUM |
| 443 | HTTPS | INFO |
| 445 | SMB | HIGH |
| 1433 | MSSQL | HIGH |
| 2575 | HL7 | MEDIUM |
| 3306 | MySQL | HIGH |
| 3389 | RDP | HIGH |
| 5900 | VNC | HIGH |

## Report

Results are saved to `report.csv` in the current folder. Each new scan overwrites the previous report.

## Limitations

- It only detects open ports. It does not find vulnerabilities or close ports.
- It checks TCP only, and only the ports listed above.
- A host that does not appear may still exist, since a firewall can hide it.
- In hospitals: coordinate with biomedical engineering, and do not scan devices connected to patients.
- Author

George Botrs Azer Junior SOC Analyst | SIEM, Log Analysis, Threat Detection
