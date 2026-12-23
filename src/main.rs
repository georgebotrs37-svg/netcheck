//! netcheck: find risky open TCP ports on YOUR OWN internal network.
//! Run only with written authorization.
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// (port, service, risk, advice)
const PORTS: &[(u16, &str, &str, &str)] = &[
    (21, "FTP", "HIGH", "Replace with SFTP"),
    (22, "SSH", "LOW", "Use keys, restrict to admin VLAN"),
    (23, "Telnet", "HIGH", "Disable, use SSH"),
    (80, "HTTP", "LOW", "Use HTTPS for logins"),
    (104, "DICOM", "MEDIUM", "Isolate imaging devices in their own VLAN"),
    (135, "MS-RPC", "MEDIUM", "Block between user segments"),
    (139, "NetBIOS", "MEDIUM", "Disable if unused"),
    (443, "HTTPS", "INFO", "Keep certificate and software updated"),
    (445, "SMB", "HIGH", "Disable SMBv1, patch, block between segments"),
    (1433, "MSSQL", "HIGH", "Allow only application servers"),
    (2575, "HL7", "MEDIUM", "Allow only integration servers"),
    (3306, "MySQL", "HIGH", "Allow only application servers"),
    (3389, "RDP", "HIGH", "Require VPN + MFA, never expose to internet"),
    (5900, "VNC", "HIGH", "Disable or tunnel through VPN"),
    (11112, "DICOM", "MEDIUM", "Isolate imaging devices in their own VLAN"),
];
const WORKERS: usize = 32; // kept low to be gentle on fragile devices

/// Accepts "a.b.c.d" or "a.b.c.d/24..32", private or loopback ranges only.
fn targets(input: &str) -> Result<Vec<Ipv4Addr>, String> {
    let (ip, prefix) = input.split_once('/').unwrap_or((input, "32"));
    let ip: Ipv4Addr = ip.parse().map_err(|_| "invalid IPv4 address")?;
    let prefix: u32 = prefix.parse().map_err(|_| "invalid prefix")?;
    if !(24..=32).contains(&prefix) {
        return Err("prefix must be between /24 and /32".into());
    }
    if !(ip.is_private() || ip.is_loopback()) {
        return Err("only private (internal) addresses are allowed".into());
    }
    let mask = u32::MAX << (32 - prefix);
    let base = u32::from(ip) & mask;
    let (mut first, mut last) = (base, base | !mask);
    if prefix < 31 {
        first += 1; // skip network address
        last -= 1; // skip broadcast address
    }
    Ok((first..=last).map(Ipv4Addr::from).collect())
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    let hosts = match targets(&arg) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Error: {e}\nUsage: netcheck <192.168.1.0/24>");
            std::process::exit(1);
        }
    };
    let jobs: Vec<(Ipv4Addr, usize)> = hosts
        .iter()
        .flat_map(|&h| (0..PORTS.len()).map(move |p| (h, p)))
        .collect();
    let next = AtomicUsize::new(0);
    let found = Mutex::new(Vec::new());

    println!("Scanning {} host(s), {} ports each...", hosts.len(), PORTS.len());
    std::thread::scope(|s| {
        for _ in 0..WORKERS {
            s.spawn(|| {
                while let Some(&(ip, p)) = jobs.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let addr = SocketAddr::from((ip, PORTS[p].0));
                    if TcpStream::connect_timeout(&addr, Duration::from_millis(700)).is_ok() {
                        found.lock().unwrap().push((ip, p));
                    }
                }
            });
        }
    });

    let mut found = found.into_inner().unwrap();
    found.sort();
    let mut csv = String::from("ip,port,service,risk,advice\n");
    for (ip, p) in &found {
        let (port, name, risk, advice) = PORTS[*p];
        println!("{ip:<15} {port:<6} {name:<8} {risk:<7} {advice}");
        csv += &format!("{ip},{port},{name},{risk},\"{advice}\"\n");
    }
    println!("Open ports found: {}", found.len());
    match std::fs::File::create("report.csv").and_then(|mut f| f.write_all(csv.as_bytes())) {
        Ok(()) => println!("Report saved to report.csv"),
        Err(e) => eprintln!("Could not save report: {e}"),
    }
}
