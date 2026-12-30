//! Route and DNS collection from procfs/resolv.conf.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};

use trihelm_protocol::{NetDns, NetRoute, NetRoutesResponse};

const MAX_ROUTES: usize = 512;
const MAX_DNS_ENTRIES: usize = 16;

fn parse_hex_ipv4(field: &str) -> Option<Ipv4Addr> {
    if field.len() != 8 {
        return None;
    }
    let value = u32::from_str_radix(field, 16).ok()?;
    // /proc/net/route stores each address as a little-endian 32-bit word.
    let b = value.to_le_bytes();
    Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
}

fn mask_prefix(mask: Ipv4Addr) -> u8 {
    u32::from(mask).leading_ones() as u8
}

pub fn parse_proc_route(text: &str) -> (Vec<NetRoute>, Option<String>) {
    let mut routes = Vec::new();
    let mut default_gateway = None;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        let Some(dest) = parse_hex_ipv4(f[1]) else {
            continue;
        };
        let Some(gateway) = parse_hex_ipv4(f[2]) else {
            continue;
        };
        let Some(mask) = parse_hex_ipv4(f[7]) else {
            continue;
        };
        let interface: String = f[0].chars().take(64).collect();
        if interface.is_empty() {
            continue;
        }
        let prefix = mask_prefix(mask);
        let destination = format!("{dest}/{prefix}");
        let gateway = (!gateway.is_unspecified()).then(|| gateway.to_string());
        let metric = f[6].parse::<u32>().ok();
        if dest.is_unspecified() && mask.is_unspecified() && default_gateway.is_none() {
            default_gateway = gateway.clone();
        }
        routes.push(NetRoute {
            destination,
            gateway,
            interface,
            metric,
        });
        if routes.len() >= MAX_ROUTES {
            break;
        }
    }
    (routes, default_gateway)
}

fn valid_dns_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

fn push_unique(list: &mut Vec<String>, value: String, max: usize) {
    if list.len() < max && !list.iter().any(|v| v == &value) {
        list.push(value);
    }
}

pub fn parse_resolv_conf(text: &str) -> NetDns {
    let mut dns = NetDns::default();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("");
        let mut parts = line.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        match keyword {
            "nameserver" => {
                if let Some(raw) = parts.next()
                    && let Ok(ip) = raw.parse::<IpAddr>()
                {
                    push_unique(&mut dns.servers, ip.to_string(), MAX_DNS_ENTRIES);
                }
            }
            "search" => {
                for token in parts {
                    if valid_dns_name(token) {
                        push_unique(&mut dns.search, token.to_string(), MAX_DNS_ENTRIES);
                    }
                }
            }
            "domain" => {
                if let Some(token) = parts.next()
                    && valid_dns_name(token)
                {
                    push_unique(&mut dns.search, token.to_string(), MAX_DNS_ENTRIES);
                }
            }
            _ => {}
        }
    }
    dns
}

pub fn host_routes() -> NetRoutesResponse {
    let route_text = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let (routes, default_gateway) = parse_proc_route(&route_text);
    let resolv = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let dns = parse_resolv_conf(&resolv);
    if let Ok(ipv6) = fs::read_to_string("/proc/net/ipv6_route") {
        let has_routes = ipv6.lines().any(|line| {
            let mut fields = line.split_whitespace();
            fields.next();
            fields.next().is_some_and(|prefix| prefix != "00")
        });
        if has_routes {
            tracing::warn!(
                "IPv6 routes are present on the host but net.routes.list returns IPv4 only"
            );
        }
    }
    NetRoutesResponse {
        routes,
        default_gateway,
        dns,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_route_with_default_gateway() {
        let text = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            eth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            eth0\t000200C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
            docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
            malformed line\n";
        let (routes, gateway) = parse_proc_route(text);
        assert_eq!(gateway.as_deref(), Some("192.0.2.1"));
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[0].destination, "0.0.0.0/0");
        assert_eq!(routes[0].gateway.as_deref(), Some("192.0.2.1"));
        assert_eq!(routes[0].interface, "eth0");
        assert_eq!(routes[0].metric, Some(100));
        assert_eq!(routes[1].destination, "192.0.2.0/24");
        assert_eq!(routes[1].gateway, None);
        assert_eq!(routes[2].destination, "172.17.0.0/16");
        assert_eq!(routes[2].metric, Some(0));
    }

    #[test]
    fn parses_resolv_conf_servers_search_and_domain() {
        let text = "# generated\n\
            nameserver 127.0.0.53\n\
            nameserver 2001:db8::1 # inline comment\n\
            nameserver not-an-ip\n\
            search lan.example home.local\n\
            domain corp.example\n\
            options edns0\n";
        let dns = parse_resolv_conf(text);
        assert_eq!(dns.servers, vec!["127.0.0.53", "2001:db8::1"]);
        assert_eq!(
            dns.search,
            vec!["lan.example", "home.local", "corp.example"]
        );
    }
}
