use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dns_lookup::lookup_addr;
use rayon::prelude::*;
use regex::Regex;

// ──────────────────────────────────────────────────────────────
// Data types
// ──────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct DeviceInfo {
    ip: Ipv4Addr,
    mac: String,
    hostname: String,
    ssh_open: bool,
}

#[derive(Clone, Debug)]
enum SearchMode {
    All,
    SshOnly,
    ByMac(String),
    ByName(String),
}

struct ScanSettings {
    ssh_port: u16,
    ping_timeout_ms: u32,
    threads: usize,
}

// ──────────────────────────────────────────────────────────────
// Network helpers
// ──────────────────────────────────────────────────────────────

fn ping(ip: Ipv4Addr, timeout_ms: u32) -> bool {
    let output = Command::new("ping")
        .args(["-n", "1", "-w", &timeout_ms.to_string(), &ip.to_string()])
        .output();

    match output {
        Ok(o) => o.status.success(),
        Err(_) => false,
    }
}

fn check_ssh(ip: Ipv4Addr, port: u16) -> bool {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    TcpStream::connect_timeout(&addr, Duration::from_millis(1500)).is_ok()
}

fn resolve_hostname(ip: Ipv4Addr) -> String {
    lookup_addr(&IpAddr::V4(ip)).unwrap_or_else(|_| "N/A".to_string())
}

fn get_arp_table() -> Vec<(Ipv4Addr, String)> {
    let output = Command::new("arp").arg("-a").output();
    let mut table = Vec::new();
    let re = Regex::new(
        r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2})"
    ).unwrap();

    if let Ok(out) = output {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(caps) = re.captures(line) {
                if let Ok(ip) = caps[1].parse::<Ipv4Addr>() {
                    let mac = caps[2].replace('-', ":").to_lowercase();
                    table.push((ip, mac));
                }
            }
        }
    }
    table
}

// ──────────────────────────────────────────────────────────────
// IP range parsing
// ──────────────────────────────────────────────────────────────

fn parse_ip_range(input: &str) -> Result<Vec<Ipv4Addr>, String> {
    let input = input.trim();

    // CIDR notation: 192.168.1.0/24
    if input.contains('/') {
        let net: ipnetwork::Ipv4Network = input
            .parse()
            .map_err(|e| format!("Invalid CIDR: {e}"))?;
        return Ok(net.iter().collect());
    }

    // Dash range: 192.168.1.1 - 192.168.1.50
    let parts: Vec<&str> = input.splitn(2, '-').collect();
    if parts.len() == 2 {
        let start: Ipv4Addr = parts[0]
            .trim()
            .parse()
            .map_err(|e| format!("Invalid start IP: {e}"))?;
        let end: Ipv4Addr = parts[1]
            .trim()
            .parse()
            .map_err(|e| format!("Invalid end IP: {e}"))?;

        let s: u32 = start.into();
        let e: u32 = end.into();
        if s > e {
            return Err("Start IP is greater than end IP".into());
        }
        return Ok((s..=e).map(Ipv4Addr::from).collect());
    }

    Err(format!("Could not parse IP range: {input}"))
}

fn normalize_mac(mac: &str) -> String {
    mac.trim().replace('-', ":").to_lowercase()
}

// ──────────────────────────────────────────────────────────────
// Scanning
// ──────────────────────────────────────────────────────────────

fn scan(ips: &[Ipv4Addr], settings: &ScanSettings) -> Vec<DeviceInfo> {
    let total = ips.len();
    let done = Arc::new(AtomicUsize::new(0));

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(settings.threads)
        .build()
        .expect("Failed to build thread pool");

    let results: Vec<Option<DeviceInfo>> = pool.install(|| {
        ips.par_iter()
            .map(|&ip| {
                let alive = ping(ip, settings.ping_timeout_ms);
                let count = done.fetch_add(1, Ordering::Relaxed) + 1;
                let pct = count * 100 / total;
                eprint!("\r  Scanning... {count}/{total}  ({pct}%)  ");

                if !alive {
                    return None;
                }

                let ssh_open = check_ssh(ip, settings.ssh_port);
                let hostname = resolve_hostname(ip);

                Some(DeviceInfo {
                    ip,
                    mac: String::new(), // filled from ARP later
                    hostname,
                    ssh_open,
                })
            })
            .collect()
    });

    eprintln!();
    results.into_iter().flatten().collect()
}

// ──────────────────────────────────────────────────────────────
// Display
// ──────────────────────────────────────────────────────────────

fn print_table(rows: &[DeviceInfo]) {
    if rows.is_empty() {
        println!("\n  No results found.\n");
        return;
    }

    let sep = "-".repeat(90);
    println!("\n{sep}");
    println!(
        "  {:<18}{:<22}{:<32}{:>6}",
        "IP", "MAC", "Hostname", "SSH"
    );
    println!("{sep}");

    let mut sorted: Vec<&DeviceInfo> = rows.iter().collect();
    sorted.sort_by_key(|d| d.ip);

    for d in &sorted {
        let ssh = if d.ssh_open { "OPEN" } else { "closed" };
        println!(
            "  {:<18}{:<22}{:<32}{:>6}",
            d.ip, d.mac, d.hostname, ssh
        );
    }
    println!("{sep}");
    println!("  Total: {} device(s)\n", rows.len());
}

// ──────────────────────────────────────────────────────────────
// Interactive prompts
// ──────────────────────────────────────────────────────────────

fn read_line(prompt: &str) -> String {
    print!("{prompt}");
    io::stdout().flush().unwrap();
    let mut buf = String::new();
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    reader.read_line(&mut buf).unwrap();
    buf.trim().to_string()
}

fn prompt_ip_range() -> Vec<Ipv4Addr> {
    println!("\n  Enter the IP range to scan.");
    println!("  Examples:  192.168.18.1 - 192.168.18.40");
    println!("             192.168.18.0/24\n");
    loop {
        let raw = read_line("  IP range: ");
        if raw.is_empty() {
            continue;
        }
        match parse_ip_range(&raw) {
            Ok(list) => return list,
            Err(e) => println!("  Error: {e}  Try again.\n"),
        }
    }
}

fn prompt_search_mode() -> SearchMode {
    println!("\n  What would you like to search for?\n");
    println!("  [1]  Show ALL reachable devices");
    println!("  [2]  Show only devices with SSH open");
    println!("  [3]  Search by MAC address");
    println!("  [4]  Search by device / hostname");
    println!();

    loop {
        let choice = read_line("  Choice [1-4]: ");
        match choice.as_str() {
            "1" => return SearchMode::All,
            "2" => return SearchMode::SshOnly,
            "3" => {
                let mac = read_line("  Enter MAC address (e.g. 54:12:34:56:78:9A): ");
                return SearchMode::ByMac(normalize_mac(&mac));
            }
            "4" => {
                let name = read_line("  Enter device name (or part of it): ");
                return SearchMode::ByName(name.to_lowercase());
            }
            _ => println!("  Invalid choice. Enter 1, 2, 3, or 4.\n"),
        }
    }
}

fn prompt_settings() -> ScanSettings {
    println!("\n  Scan settings (press Enter to accept defaults):\n");

    let ssh_port = {
        let raw = read_line("  SSH port [22]: ");
        raw.parse::<u16>().unwrap_or(22)
    };

    let ping_timeout_ms = {
        let raw = read_line("  Ping timeout in ms [1000]: ");
        raw.parse::<u32>().unwrap_or(1000)
    };

    let threads = {
        let raw = read_line("  Max threads [50]: ");
        raw.parse::<usize>().unwrap_or(50)
    };

    ScanSettings {
        ssh_port,
        ping_timeout_ms,
        threads,
    }
}

// ──────────────────────────────────────────────────────────────
// Main
// ──────────────────────────────────────────────────────────────

fn main() {
    println!();
    println!("{}", "=".repeat(90));
    println!("  NETWORK SCANNER  -  Discover devices by IP range, MAC, or hostname");
    println!("{}", "=".repeat(90));

    loop {
        // 1. IP range
        let ips = prompt_ip_range();
        println!("\n  Range contains {} address(es).", ips.len());

        // 2. Search mode
        let mode = prompt_search_mode();

        // 3. Settings
        let settings = prompt_settings();

        // 4. Scan
        println!(
            "\n  Starting scan ({} hosts, {} threads)...\n",
            ips.len(),
            settings.threads
        );
        let mut results = scan(&ips, &settings);

        // 5. Enrich with ARP table (MAC addresses)
        let arp = get_arp_table();
        for dev in &mut results {
            dev.mac = arp
                .iter()
                .find(|(ip, _)| *ip == dev.ip)
                .map(|(_, mac)| mac.clone())
                .unwrap_or_else(|| "N/A".into());
        }

        // 6. Filter based on search mode
        let filtered: Vec<DeviceInfo> = match &mode {
            SearchMode::All => results,
            SearchMode::SshOnly => results.into_iter().filter(|d| d.ssh_open).collect(),
            SearchMode::ByMac(target) => results
                .into_iter()
                .filter(|d| d.mac != "N/A" && d.mac.contains(target.as_str()))
                .collect(),
            SearchMode::ByName(target) => results
                .into_iter()
                .filter(|d| {
                    d.hostname != "N/A" && d.hostname.to_lowercase().contains(target.as_str())
                })
                .collect(),
        };

        // 7. Display
        print_table(&filtered);

        // 8. Again?
        let again = read_line("  Run another scan? [y/N]: ");
        if !matches!(again.to_lowercase().as_str(), "y" | "yes") {
            println!("  Done. Goodbye.\n");
            break;
        }
    }
}
