//! Unified host + Docker port inventory builder.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use trihelm_protocol::{NetPort, PortInventoryResponse, UnifiedPort};

use super::docker::DockerContainerInfo;

const MAX_PORTS: usize = 2048;
const MAX_WARNINGS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerPortEntry {
    pub container_id: String,
    pub container_name: String,
    pub project: Option<String>,
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: u16,
    pub proto: String,
}

fn normalize_bind_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    let trimmed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if trimmed.is_empty() {
        return "0.0.0.0".into();
    }
    match trimmed.parse::<IpAddr>() {
        Ok(ip) => ip.to_canonical().to_string(),
        Err(_) => trimmed.to_string(),
    }
}

fn normalize_proto(raw: &str) -> String {
    let mut proto = raw.trim().to_ascii_lowercase();
    if proto.len() > 1
        && proto.ends_with('6')
        && (proto.starts_with("tcp") || proto.starts_with("udp") || proto.starts_with("sctp"))
    {
        proto.pop();
    }
    if proto.is_empty() {
        "tcp".into()
    } else {
        proto
    }
}

pub fn classify_scope(bind_addr: &str, lan_addrs: &[String]) -> &'static str {
    let normalized = normalize_bind_addr(bind_addr);
    let Ok(ip) = normalized.parse::<IpAddr>() else {
        return "unknown";
    };
    let ip = ip.to_canonical();
    if ip.is_loopback() {
        "loopback"
    } else if ip.is_unspecified() {
        "any"
    } else if lan_addrs.iter().any(|addr| {
        normalize_bind_addr(addr)
            .parse::<IpAddr>()
            .map(|candidate| candidate.to_canonical() == ip)
            .unwrap_or(false)
    }) {
        "lan"
    } else {
        "unknown"
    }
}

pub fn docker_port_entries(containers: &[DockerContainerInfo]) -> Vec<DockerPortEntry> {
    let mut out = Vec::new();
    for container in containers {
        for binding in &container.ports {
            out.push(DockerPortEntry {
                container_id: container.id.clone(),
                container_name: container.name.clone(),
                project: container.project.clone(),
                host_ip: normalize_bind_addr(&binding.host_ip),
                host_port: binding.host_port,
                container_port: binding.container_port,
                proto: normalize_proto(&binding.proto),
            });
        }
    }
    out
}

fn push_warning(warnings: &mut Vec<String>, warning: String) {
    if warnings.len() < MAX_WARNINGS && !warnings.iter().any(|w| w == &warning) {
        warnings.push(warning);
    }
}

fn nonempty(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.is_empty())
}

type PortKey = (String, String, u16);

pub fn build_port_inventory(
    host_ports: Vec<NetPort>,
    docker_entries: Vec<DockerPortEntry>,
    lan_addrs: &[String],
    warnings: Vec<String>,
) -> PortInventoryResponse {
    let mut merged: BTreeMap<PortKey, UnifiedPort> = BTreeMap::new();
    let mut host_fallback: HashMap<PortKey, (Option<u32>, Option<String>)> = HashMap::new();
    let mut warnings_out = Vec::new();
    for warning in warnings {
        push_warning(&mut warnings_out, warning);
    }

    for host in host_ports {
        let proto = normalize_proto(&host.proto);
        let bind_addr = normalize_bind_addr(&host.addr);
        let key = (proto.clone(), bind_addr.clone(), host.port);
        host_fallback
            .entry(key.clone())
            .or_insert_with(|| (host.pid, host.process.clone()));
        let scope = classify_scope(&bind_addr, lan_addrs).to_string();
        let entry = UnifiedPort {
            proto,
            bind_addr,
            port: host.port,
            scope,
            owner_kind: "host".into(),
            owner_name: host.process.clone(),
            pid: host.pid,
            container_id: None,
            container_name: None,
            project: None,
            container_port: None,
            process: host.process,
        };
        merged.entry(key).or_insert(entry);
    }

    for docker in docker_entries {
        let proto = normalize_proto(&docker.proto);
        let bind_addr = normalize_bind_addr(&docker.host_ip);
        let key = (proto.clone(), bind_addr.clone(), docker.host_port);
        let (pid, process) = host_fallback
            .get(&key)
            .map(|(pid, process)| (*pid, process.clone()))
            .unwrap_or((None, None));
        let scope = classify_scope(&bind_addr, lan_addrs).to_string();
        let container_name = nonempty(Some(docker.container_name));
        let entry = UnifiedPort {
            proto,
            bind_addr,
            port: docker.host_port,
            scope,
            owner_kind: "docker".into(),
            owner_name: container_name.clone(),
            pid,
            container_id: nonempty(Some(docker.container_id)),
            container_name,
            project: nonempty(docker.project),
            container_port: Some(docker.container_port),
            process,
        };
        merged.insert(key, entry);
    }

    let mut ports: Vec<UnifiedPort> = merged.into_values().collect();
    ports.sort_by(|a, b| {
        a.port
            .cmp(&b.port)
            .then_with(|| a.proto.cmp(&b.proto))
            .then_with(|| a.bind_addr.cmp(&b.bind_addr))
            .then_with(|| a.owner_kind.cmp(&b.owner_kind))
    });
    if ports.len() > MAX_PORTS {
        ports.truncate(MAX_PORTS);
        push_warning(
            &mut warnings_out,
            format!("Список портов усечён до {MAX_PORTS} записей."),
        );
    }
    PortInventoryResponse {
        ports,
        warnings: warnings_out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host_port(
        proto: &str,
        addr: &str,
        port: u16,
        process: Option<&str>,
        pid: Option<u32>,
    ) -> NetPort {
        NetPort {
            proto: proto.into(),
            addr: addr.into(),
            port,
            state: "LISTEN".into(),
            process: process.map(str::to_string),
            pid,
        }
    }

    fn docker_entry(
        container_id: &str,
        container_name: &str,
        project: Option<&str>,
        host_ip: &str,
        host_port: u16,
        container_port: u16,
        proto: &str,
    ) -> DockerPortEntry {
        DockerPortEntry {
            container_id: container_id.into(),
            container_name: container_name.into(),
            project: project.map(str::to_string),
            host_ip: host_ip.into(),
            host_port,
            container_port,
            proto: proto.into(),
        }
    }

    #[test]
    fn classifies_bind_scope() {
        let lan = vec!["192.0.2.10".to_string(), "fe80::1".to_string()];
        assert_eq!(classify_scope("127.0.0.1", &lan), "loopback");
        assert_eq!(classify_scope("127.9.9.9", &lan), "loopback");
        assert_eq!(classify_scope("::1", &lan), "loopback");
        assert_eq!(classify_scope("0.0.0.0", &lan), "any");
        assert_eq!(classify_scope("::", &lan), "any");
        assert_eq!(classify_scope("192.0.2.10", &lan), "lan");
        assert_eq!(classify_scope("fe80::1", &lan), "lan");
        assert_eq!(classify_scope("10.0.0.5", &lan), "unknown");
        assert_eq!(classify_scope("garbage", &lan), "unknown");
    }

    #[test]
    fn merges_host_and_docker_ports_by_key() {
        let host_ports = vec![
            host_port("tcp", "0.0.0.0", 8006, Some("docker-proxy"), Some(300)),
            host_port("tcp", "127.0.0.1", 2222, Some("sshd"), Some(10)),
            host_port("tcp6", "::", 8443, Some("panel"), Some(20)),
            host_port("udp", "0.0.0.0", 5353, None, None),
        ];
        let docker_entries = vec![
            docker_entry(
                "1111111111111111111111111111111111111111111111111111111111111111",
                "web",
                Some("shop"),
                "0.0.0.0",
                8006,
                8006,
                "tcp",
            ),
            // Duplicate binding must be collapsed.
            docker_entry(
                "1111111111111111111111111111111111111111111111111111111111111111",
                "web",
                Some("shop"),
                "0.0.0.0",
                8006,
                8006,
                "tcp",
            ),
            docker_entry(
                "2222222222222222222222222222222222222222222222222222222222222222",
                "proxy",
                None,
                "::",
                8443,
                443,
                "tcp",
            ),
            docker_entry(
                "3333333333333333333333333333333333333333333333333333333333333333",
                "api",
                Some("shop"),
                "127.0.0.1",
                3000,
                3000,
                "tcp",
            ),
        ];
        let lan = vec!["192.0.2.10".to_string()];
        let resp = build_port_inventory(host_ports, docker_entries, &lan, Vec::new());
        assert!(resp.warnings.is_empty());
        let ports: Vec<u16> = resp.ports.iter().map(|p| p.port).collect();
        assert_eq!(ports, vec![2222, 3000, 5353, 8006, 8443]);

        let sshd = &resp.ports[0];
        assert_eq!(sshd.owner_kind, "host");
        assert_eq!(sshd.owner_name.as_deref(), Some("sshd"));
        assert_eq!(sshd.scope, "loopback");
        assert_eq!(sshd.pid, Some(10));

        let api = &resp.ports[1];
        assert_eq!(api.owner_kind, "docker");
        assert_eq!(api.scope, "loopback");
        assert_eq!(api.container_name.as_deref(), Some("api"));
        assert_eq!(api.project.as_deref(), Some("shop"));
        assert_eq!(api.container_port, Some(3000));
        assert_eq!(api.process, None);

        let dns = &resp.ports[2];
        assert_eq!(dns.proto, "udp");
        assert_eq!(dns.scope, "any");
        assert_eq!(dns.owner_kind, "host");

        let web = &resp.ports[3];
        assert_eq!(web.proto, "tcp");
        assert_eq!(web.bind_addr, "0.0.0.0");
        assert_eq!(web.scope, "any");
        assert_eq!(web.owner_kind, "docker");
        assert_eq!(web.owner_name.as_deref(), Some("web"));
        assert_eq!(web.container_name.as_deref(), Some("web"));
        assert_eq!(web.project.as_deref(), Some("shop"));
        assert_eq!(web.container_port, Some(8006));
        assert!(web.container_id.as_deref().unwrap().starts_with("1111"));
        // Docker wins ownership, host socket gives process/pid fallback.
        assert_eq!(web.process.as_deref(), Some("docker-proxy"));
        assert_eq!(web.pid, Some(300));

        let proxy = &resp.ports[4];
        assert_eq!(proxy.proto, "tcp");
        assert_eq!(proxy.bind_addr, "::");
        assert_eq!(proxy.scope, "any");
        assert_eq!(proxy.owner_kind, "docker");
        assert_eq!(proxy.container_name.as_deref(), Some("proxy"));
        assert_eq!(proxy.container_port, Some(443));
        assert_eq!(proxy.process.as_deref(), Some("panel"));
        assert_eq!(proxy.pid, Some(20));
    }
}
