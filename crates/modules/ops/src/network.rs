//! Network module: interfaces, listening ports and active connections from /sys and /proc.

mod docker;
mod ports;
mod routes;
mod topology;

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use async_trait::async_trait;
use serde_json::{Value, json};
use trihelm_core::{CallContext, ConfirmKind, Handler, MethodSpec, Module, ModuleRegistry};
use trihelm_protocol::{
    ConnectionsResponse, InterfacesResponse, ModuleManifest, NetConnection, NetInterface, NetPort,
    PermissionSpec, PortsResponse, RpcError, UiContribution,
};

pub struct NetworkModule;

impl Default for NetworkModule {
    fn default() -> Self {
        Self
    }
}

impl NetworkModule {
    pub fn new() -> Self {
        Self
    }
}

fn read_trim(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn interface_addrs() -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
        return map;
    };
    for ifa in addrs {
        let ip: Option<IpAddr> = ifa.address.as_ref().and_then(|a| {
            if let Some(v4) = a.as_sockaddr_in() {
                Some(IpAddr::V4(v4.ip()))
            } else {
                a.as_sockaddr_in6().map(|v6| IpAddr::V6(v6.ip()))
            }
        });
        if let Some(ip) = ip {
            let list = map.entry(ifa.interface_name).or_default();
            let s = ip.to_string();
            if !list.contains(&s) {
                list.push(s);
            }
        }
    }
    map
}

fn interfaces() -> Vec<NetInterface> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir("/sys/class/net") else {
        return out;
    };
    let mut addrs = interface_addrs();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let base = format!("/sys/class/net/{name}");
        let read = |f: &str| read_trim(&format!("{base}/{f}"));
        out.push(NetInterface {
            name: name.clone(),
            addrs: addrs.remove(&name).unwrap_or_default(),
            mac: read("address").unwrap_or_default(),
            state: read("operstate").unwrap_or_else(|| "unknown".into()),
            mtu: read("mtu").and_then(|s| s.parse().ok()).unwrap_or(0),
            rx_bytes: read("statistics/rx_bytes")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            tx_bytes: read("statistics/tx_bytes")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            speed_mbps: read("speed")
                .and_then(|s| s.parse::<i64>().ok())
                .and_then(|v| u32::try_from(v).ok()),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn parse_hex_addr(hex: &str, v6: bool) -> Option<String> {
    if v6 {
        if hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for word in 0..4 {
            let part = &hex[word * 8..word * 8 + 8];
            let val = u32::from_str_radix(part, 16).ok()?;
            let le = val.to_le_bytes();
            // /proc stores each 32-bit word in host (little-endian) byte order.
            bytes[word * 4..word * 4 + 4].copy_from_slice(&le);
        }
        Some(Ipv6Addr::from(bytes).to_string())
    } else {
        if hex.len() != 8 {
            return None;
        }
        let val = u32::from_str_radix(hex, 16).ok()?;
        let b = val.to_le_bytes();
        Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string())
    }
}

fn parse_addr_port(field: &str, v6: bool) -> Option<(String, u16)> {
    let (addr, port) = field.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    Some((parse_hex_addr(addr, v6)?, port))
}

fn socket_owners() -> HashMap<String, (u32, String)> {
    let mut map = HashMap::new();
    let Ok(procs) = fs::read_dir("/proc") else {
        return map;
    };
    for p in procs.flatten() {
        let name = p.file_name().to_string_lossy().to_string();
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let comm = read_trim(&format!("/proc/{pid}/comm")).unwrap_or_default();
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                let t = target.to_string_lossy();
                if let Some(inode) = t.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) {
                    map.entry(inode.to_string()).or_insert((pid, comm.clone()));
                }
            }
        }
    }
    map
}

fn state_name(code: &str) -> &'static str {
    match code {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

struct RawSocket {
    proto: &'static str,
    local: (String, u16),
    remote: Option<(String, u16)>,
    state: String,
    inode: String,
}

fn parse_table(path: &str, proto: &'static str, v6: bool, out: &mut Vec<RawSocket>) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let Some(local) = parse_addr_port(f[1], v6) else {
            continue;
        };
        let remote = parse_addr_port(f[2], v6);
        out.push(RawSocket {
            proto,
            local,
            remote,
            state: state_name(f[3]).to_string(),
            inode: f[9].to_string(),
        });
    }
}

fn all_sockets() -> Vec<RawSocket> {
    let mut out = Vec::new();
    parse_table("/proc/net/tcp", "tcp", false, &mut out);
    parse_table("/proc/net/tcp6", "tcp6", true, &mut out);
    parse_table("/proc/net/udp", "udp", false, &mut out);
    parse_table("/proc/net/udp6", "udp6", true, &mut out);
    out
}

fn ports() -> Vec<NetPort> {
    let owners = socket_owners();
    let mut out = Vec::new();
    for s in all_sockets() {
        let listening = (s.proto.starts_with("tcp") && s.state == "LISTEN")
            || (s.proto.starts_with("udp") && s.state == "CLOSE");
        if !listening {
            continue;
        }
        let owner = owners.get(&s.inode);
        out.push(NetPort {
            proto: s.proto.to_string(),
            addr: s.local.0.clone(),
            port: s.local.1,
            state: if s.proto.starts_with("tcp") {
                "LISTEN".into()
            } else {
                "UNCONN".into()
            },
            process: owner.map(|(_, n)| n.clone()),
            pid: owner.map(|(p, _)| *p),
        });
    }
    out.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.proto.cmp(&b.proto)));
    out.dedup_by(|a, b| a.port == b.port && a.proto == b.proto && a.addr == b.addr);
    out
}

fn connections() -> Vec<NetConnection> {
    let owners = socket_owners();
    let mut out = Vec::new();
    for s in all_sockets() {
        if s.proto.starts_with("tcp") && s.state == "LISTEN" {
            continue;
        }
        if s.proto.starts_with("udp") {
            continue;
        }
        let Some(remote) = s.remote else {
            continue;
        };
        let owner = owners.get(&s.inode);
        out.push(NetConnection {
            proto: s.proto.to_string(),
            local_addr: s.local.0.clone(),
            local_port: s.local.1,
            remote_addr: remote.0,
            remote_port: remote.1,
            state: s.state.clone(),
            process: owner.map(|(_, n)| n.clone()),
            pid: owner.map(|(p, _)| *p),
        });
    }
    out.truncate(200);
    out
}

async fn list_interfaces(_ctx: CallContext, _params: Value) -> Result<Value, RpcError> {
    Ok(json!(InterfacesResponse {
        interfaces: interfaces()
    }))
}

async fn list_ports(_ctx: CallContext, _params: Value) -> Result<Value, RpcError> {
    Ok(json!(PortsResponse { ports: ports() }))
}

async fn list_connections(_ctx: CallContext, _params: Value) -> Result<Value, RpcError> {
    Ok(json!(ConnectionsResponse {
        connections: connections()
    }))
}

async fn topology_get(_ctx: CallContext, _params: Value) -> Result<Value, RpcError> {
    let interfaces = interfaces();
    let host_label = read_trim("/etc/hostname")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "host".into());
    let ((networks, network_warning), (containers, container_warnings)) =
        tokio::join!(docker::collect_networks(), docker::collect_containers());
    let mut warnings = Vec::new();
    if let Some(warning) = network_warning {
        warnings.push(warning);
    }
    warnings.extend(container_warnings);
    Ok(json!(topology::build_topology(
        &host_label,
        &interfaces,
        &networks,
        &containers,
        warnings,
        trihelm_protocol::now_ms(),
    )))
}

async fn routes_list(_ctx: CallContext, _params: Value) -> Result<Value, RpcError> {
    Ok(json!(routes::host_routes()))
}

async fn ports_inventory(_ctx: CallContext, _params: Value) -> Result<Value, RpcError> {
    let host_ports = ports();
    let lan_addrs: Vec<String> = interfaces()
        .into_iter()
        .flat_map(|iface| iface.addrs)
        .collect();
    let (containers, warnings) = docker::collect_containers().await;
    let docker_entries = ports::docker_port_entries(&containers);
    Ok(json!(ports::build_port_inventory(
        host_ports,
        docker_entries,
        &lan_addrs,
        warnings,
    )))
}

#[async_trait]
impl Module for NetworkModule {
    fn manifest(&self) -> ModuleManifest {
        ModuleManifest {
            id: "network".into(),
            version: trihelm_protocol::VERSION.into(),
            protocol_min: trihelm_protocol::PROTOCOL_VERSION,
            permissions: vec![PermissionSpec {
                id: "net.read".into(),
                description: "Просмотр интерфейсов, топологии, маршрутов, портов и соединений"
                    .into(),
            }],
            ui: Some(UiContribution {
                screen: "network".into(),
                title: "Сеть".into(),
                icon: "network".into(),
                order: 50,
            }),
        }
    }

    fn register(&self, reg: &mut ModuleRegistry) -> anyhow::Result<()> {
        reg.register(MethodSpec {
            name: "net.interfaces.list",
            permission: "net.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(list_interfaces),
        });
        reg.register(MethodSpec {
            name: "net.ports.list",
            permission: "net.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(list_ports),
        });
        reg.register(MethodSpec {
            name: "net.connections.list",
            permission: "net.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(list_connections),
        });
        reg.register(MethodSpec {
            name: "net.topology.get",
            permission: "net.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(topology_get),
        });
        reg.register(MethodSpec {
            name: "net.routes.list",
            permission: "net.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(routes_list),
        });
        reg.register(MethodSpec {
            name: "net.ports.inventory",
            permission: "net.read",
            mutating: false,
            confirm: ConfirmKind::None,
            audit: false,
            handler: Handler::new(ports_inventory),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_proc_addresses() {
        assert_eq!(parse_hex_addr("0100007F", false).unwrap(), "127.0.0.1");
        assert_eq!(parse_hex_addr("00000000", false).unwrap(), "0.0.0.0");
        assert_eq!(
            parse_hex_addr("00000000000000000000000001000000", true).unwrap(),
            "::1"
        );
        assert_eq!(parse_hex_addr("zz", false), None);
    }

    #[test]
    fn parses_socket_fields() {
        let (a, p) = parse_addr_port("0100007F:1F90", false).unwrap();
        assert_eq!((a.as_str(), p), ("127.0.0.1", 8080));
        assert_eq!(state_name("0A"), "LISTEN");
        assert_eq!(state_name("01"), "ESTABLISHED");
    }

    #[test]
    fn registers_network_methods() {
        let mut reg = ModuleRegistry::new();
        NetworkModule::new().register(&mut reg).unwrap();
        for name in [
            "net.interfaces.list",
            "net.ports.list",
            "net.connections.list",
            "net.topology.get",
            "net.routes.list",
            "net.ports.inventory",
        ] {
            assert!(reg.contains(name), "missing {name}");
        }
    }
}
