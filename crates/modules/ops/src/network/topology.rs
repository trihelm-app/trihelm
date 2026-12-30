//! Host + Docker topology graph builder.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use trihelm_protocol::{NetInterface, TopologyEdge, TopologyNode, TopologyResponse};

use super::docker::{DockerContainerInfo, DockerNetworkInfo, shorten_id};

const MAX_INTERFACES: usize = 256;
const MAX_NETWORKS: usize = 128;
const MAX_CONTAINERS: usize = 256;
const MAX_ATTACHMENTS_PER_CONTAINER: usize = 16;
const MAX_PUBLISH_PER_CONTAINER: usize = 64;
const MAX_EDGES: usize = 8192;
const MAX_WARNINGS: usize = 32;

fn push_warning(warnings: &mut Vec<String>, warning: String) {
    let warning: String = warning.chars().take(300).collect();
    if warnings.len() < MAX_WARNINGS && !warnings.iter().any(|w| w == &warning) {
        warnings.push(warning);
    }
}

fn push_node(nodes: &mut Vec<TopologyNode>, seen: &mut BTreeSet<String>, node: TopologyNode) {
    if seen.insert(node.id.clone()) {
        nodes.push(node);
    }
}

fn push_edge(edges: &mut Vec<TopologyEdge>, seen: &mut BTreeSet<String>, mut edge: TopologyEdge) {
    if edges.len() >= MAX_EDGES {
        return;
    }
    if !seen.insert(edge.id.clone()) {
        let base = edge.id.clone();
        let mut suffix = 2usize;
        loop {
            let candidate = format!("{base}:{suffix}");
            if seen.insert(candidate.clone()) {
                edge.id = candidate;
                break;
            }
            suffix += 1;
        }
    }
    edges.push(edge);
}

fn empty_meta() -> BTreeMap<String, String> {
    BTreeMap::new()
}

pub fn build_topology(
    host_label: &str,
    interfaces: &[NetInterface],
    networks: &[DockerNetworkInfo],
    containers: &[DockerContainerInfo],
    warnings: Vec<String>,
    generated_at_ms: u64,
) -> TopologyResponse {
    let host_label = {
        let trimmed = host_label.trim();
        if trimmed.is_empty() { "host" } else { trimmed }
    };
    let mut nodes: Vec<TopologyNode> = Vec::new();
    let mut edges: Vec<TopologyEdge> = Vec::new();
    let mut seen_nodes: BTreeSet<String> = BTreeSet::new();
    let mut seen_edges: BTreeSet<String> = BTreeSet::new();
    let mut warnings_out: Vec<String> = Vec::new();
    for warning in warnings {
        push_warning(&mut warnings_out, warning);
    }
    if interfaces.len() > MAX_INTERFACES
        || networks.len() > MAX_NETWORKS
        || containers.len() > MAX_CONTAINERS
    {
        push_warning(
            &mut warnings_out,
            "Топология усечена по лимиту узлов.".into(),
        );
    }

    push_node(
        &mut nodes,
        &mut seen_nodes,
        TopologyNode {
            id: "host".into(),
            kind: "host".into(),
            label: host_label.to_string(),
            subtitle: None,
            status: "online".into(),
            meta: empty_meta(),
        },
    );

    let interfaces: Vec<&NetInterface> = interfaces.iter().take(MAX_INTERFACES).collect();
    let mut iface_names: BTreeSet<String> = BTreeSet::new();
    for iface in &interfaces {
        let id = format!("iface:{}", iface.name);
        let mut meta = BTreeMap::new();
        meta.insert("addresses".into(), iface.addrs.join(", "));
        if !iface.mac.is_empty() {
            meta.insert("mac".into(), iface.mac.clone());
        }
        meta.insert("mtu".into(), iface.mtu.to_string());
        meta.insert("state".into(), iface.state.clone());
        if let Some(speed) = iface.speed_mbps {
            meta.insert("speed_mbps".into(), speed.to_string());
        }
        let subtitle = if !iface.addrs.is_empty() {
            Some(iface.addrs.join(", "))
        } else if !iface.mac.is_empty() {
            Some(iface.mac.clone())
        } else {
            None
        };
        let status = if iface.state.is_empty() {
            "unknown".into()
        } else {
            iface.state.clone()
        };
        push_node(
            &mut nodes,
            &mut seen_nodes,
            TopologyNode {
                id: id.clone(),
                kind: "interface".into(),
                label: iface.name.clone(),
                subtitle,
                status,
                meta,
            },
        );
        iface_names.insert(iface.name.clone());
        push_edge(
            &mut edges,
            &mut seen_edges,
            TopologyEdge {
                id: format!("edge:host:has_interface:{}", iface.name),
                from: "host".into(),
                to: id,
                kind: "has_interface".into(),
                label: None,
                meta: empty_meta(),
            },
        );
    }

    let networks: Vec<&DockerNetworkInfo> = networks.iter().take(MAX_NETWORKS).collect();
    let mut net_by_name: HashMap<String, String> = HashMap::new();
    let mut net_by_id: HashMap<String, String> = HashMap::new();
    for network in &networks {
        let id = format!("docker_network:{}", shorten_id(&network.id));
        let mut meta = BTreeMap::new();
        meta.insert("driver".into(), network.driver.clone());
        meta.insert("subnet".into(), network.subnets.join(", "));
        meta.insert("internal".into(), network.internal.to_string());
        let label = if network.name.is_empty() {
            shorten_id(&network.id)
        } else {
            network.name.clone()
        };
        let subtitle = if !network.subnets.is_empty() {
            Some(network.subnets.join(", "))
        } else if !network.driver.is_empty() {
            Some(network.driver.clone())
        } else {
            None
        };
        push_node(
            &mut nodes,
            &mut seen_nodes,
            TopologyNode {
                id: id.clone(),
                kind: "docker_network".into(),
                label,
                subtitle,
                status: "active".into(),
                meta,
            },
        );
        net_by_name
            .entry(network.name.clone())
            .or_insert_with(|| id.clone());
        net_by_id
            .entry(network.id.clone())
            .or_insert_with(|| id.clone());

        if network.driver.eq_ignore_ascii_case("bridge") {
            let bridge_candidate = if let Some(name) = network.bridge_name.as_deref() {
                Some(name.to_string())
            } else if network.name == "bridge" {
                Some("docker0".to_string())
            } else {
                Some(format!("br-{}", shorten_id(&network.id)))
            };
            if let Some(candidate) = bridge_candidate
                && iface_names.contains(&candidate)
            {
                push_edge(
                    &mut edges,
                    &mut seen_edges,
                    TopologyEdge {
                        id: format!("edge:iface:{candidate}:bridge:{id}"),
                        from: format!("iface:{candidate}"),
                        to: id.clone(),
                        kind: "bridge".into(),
                        label: None,
                        meta: empty_meta(),
                    },
                );
            }
        }
    }

    let containers: Vec<&DockerContainerInfo> = containers.iter().take(MAX_CONTAINERS).collect();
    for container in &containers {
        let short = shorten_id(&container.id);
        let node_id = format!("container:{short}");
        let label = if container.name.is_empty() {
            short.clone()
        } else {
            container.name.clone()
        };
        let state = if container.state.is_empty() {
            "unknown".to_string()
        } else {
            container.state.clone()
        };
        let status_text = if container.status.is_empty() {
            state.clone()
        } else {
            container.status.clone()
        };
        let mut meta = BTreeMap::new();
        meta.insert("image".into(), container.image.clone());
        meta.insert("status".into(), status_text);
        if let Some(project) = container.project.as_deref().filter(|p| !p.is_empty()) {
            meta.insert("project".into(), project.to_string());
        }
        let subtitle = if !container.image.is_empty() {
            Some(container.image.clone())
        } else {
            container.project.clone()
        };
        push_node(
            &mut nodes,
            &mut seen_nodes,
            TopologyNode {
                id: node_id.clone(),
                kind: "container".into(),
                label: label.clone(),
                subtitle,
                status: state,
                meta,
            },
        );

        let mode = container.network_mode.as_deref().unwrap_or("");
        if mode.eq_ignore_ascii_case("host") {
            push_edge(
                &mut edges,
                &mut seen_edges,
                TopologyEdge {
                    id: format!("edge:{node_id}:host:host"),
                    from: node_id.clone(),
                    to: "host".into(),
                    kind: "host".into(),
                    label: None,
                    meta: empty_meta(),
                },
            );
        } else {
            let mut attachments: Vec<(String, Option<String>)> = Vec::new();
            if !container.networks.is_empty() {
                for net in container
                    .networks
                    .iter()
                    .take(MAX_ATTACHMENTS_PER_CONTAINER)
                {
                    attachments.push((net.name.clone(), net.id.clone()));
                }
            } else if !mode.is_empty()
                && !mode.eq_ignore_ascii_case("default")
                && !mode.eq_ignore_ascii_case("none")
                && !mode.starts_with("container:")
            {
                attachments.push((mode.to_string(), None));
            }
            for (name, net_id) in attachments {
                let target = net_id
                    .as_deref()
                    .and_then(|id| net_by_id.get(id))
                    .or_else(|| net_by_name.get(&name))
                    .cloned();
                if let Some(target) = target {
                    push_edge(
                        &mut edges,
                        &mut seen_edges,
                        TopologyEdge {
                            id: format!("edge:{node_id}:attached:{target}"),
                            from: node_id.clone(),
                            to: target,
                            kind: "attached".into(),
                            label: None,
                            meta: empty_meta(),
                        },
                    );
                } else if !name.is_empty() {
                    push_warning(
                        &mut warnings_out,
                        format!("Контейнер {label} подключён к неизвестной сети {name}"),
                    );
                }
            }
        }

        for binding in container.ports.iter().take(MAX_PUBLISH_PER_CONTAINER) {
            let host_ip = {
                let trimmed = binding.host_ip.trim();
                if trimmed.is_empty() {
                    "0.0.0.0"
                } else {
                    trimmed
                }
            };
            push_edge(
                &mut edges,
                &mut seen_edges,
                TopologyEdge {
                    id: format!(
                        "edge:host:publish:{}:{}:{}:{}:{}",
                        node_id, binding.proto, host_ip, binding.host_port, binding.container_port
                    ),
                    from: "host".into(),
                    to: node_id.clone(),
                    kind: "publish".into(),
                    label: Some(format!(
                        "{host_ip}:{} -> {}/{}",
                        binding.host_port, binding.container_port, binding.proto
                    )),
                    meta: empty_meta(),
                },
            );
        }
    }

    TopologyResponse {
        generated_at_ms,
        nodes,
        edges,
        warnings: warnings_out,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn iface(name: &str, addrs: &[&str], state: &str, speed: Option<u32>) -> NetInterface {
        NetInterface {
            name: name.into(),
            addrs: addrs.iter().map(|s| s.to_string()).collect(),
            mac: format!("aa:bb:cc:dd:ee:{:02x}", name.len()),
            state: state.into(),
            mtu: 1500,
            rx_bytes: 0,
            tx_bytes: 0,
            speed_mbps: speed,
        }
    }

    #[test]
    fn builds_topology_from_host_and_docker_fixtures() {
        let ifaces = vec![
            iface("enp1s0", &["192.0.2.10", "fe80::1"], "up", Some(1000)),
            iface("docker0", &["172.17.0.1"], "up", None),
            iface("br-abcdef012345", &["172.20.0.1"], "up", None),
        ];
        let networks = vec![
            DockerNetworkInfo {
                id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
                name: "bridge".into(),
                driver: "bridge".into(),
                internal: false,
                bridge_name: Some("docker0".into()),
                subnets: vec!["172.17.0.0/16".into()],
            },
            DockerNetworkInfo {
                id: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".into(),
                name: "app_net".into(),
                driver: "bridge".into(),
                internal: false,
                bridge_name: None,
                subnets: vec!["172.20.0.0/16".into()],
            },
            DockerNetworkInfo {
                id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                name: "host".into(),
                driver: "host".into(),
                internal: false,
                bridge_name: None,
                subnets: vec![],
            },
        ];
        let web_id = "1111111111111111111111111111111111111111111111111111111111111111";
        let host_id = "2222222222222222222222222222222222222222222222222222222222222222";
        let db_id = "3333333333333333333333333333333333333333333333333333333333333333";
        let containers = vec![
            DockerContainerInfo {
                id: web_id.into(),
                name: "web".into(),
                image: "nginx:1.27".into(),
                state: "running".into(),
                status: "Up 2 hours".into(),
                project: Some("shop".into()),
                network_mode: Some("app_net".into()),
                networks: vec![super::super::docker::ContainerNetwork {
                    name: "app_net".into(),
                    id: Some(networks[1].id.clone()),
                }],
                ports: vec![
                    super::super::docker::DockerPortBinding {
                        host_ip: "0.0.0.0".into(),
                        host_port: 8080,
                        container_port: 80,
                        proto: "tcp".into(),
                    },
                    super::super::docker::DockerPortBinding {
                        host_ip: "127.0.0.1".into(),
                        host_port: 8081,
                        container_port: 80,
                        proto: "tcp".into(),
                    },
                ],
            },
            DockerContainerInfo {
                id: host_id.into(),
                name: "agent".into(),
                image: "busybox".into(),
                state: "running".into(),
                status: "Up".into(),
                project: None,
                network_mode: Some("host".into()),
                networks: vec![],
                ports: vec![],
            },
            DockerContainerInfo {
                id: db_id.into(),
                name: "db".into(),
                image: "postgres:16".into(),
                state: "exited".into(),
                status: "Exited (0)".into(),
                project: Some("shop".into()),
                network_mode: Some("bridge".into()),
                networks: vec![super::super::docker::ContainerNetwork {
                    name: "bridge".into(),
                    id: Some(networks[0].id.clone()),
                }],
                ports: vec![],
            },
        ];
        let warnings = vec!["Docker недоступен".to_string()];
        let resp = build_topology(
            "panel-host",
            &ifaces,
            &networks,
            &containers,
            warnings.clone(),
            1_700_000_000_000,
        );
        assert_eq!(resp.generated_at_ms, 1_700_000_000_000);
        assert_eq!(resp.warnings, warnings);

        let node = |id: &str| {
            resp.nodes
                .iter()
                .find(|n| n.id == id)
                .unwrap_or_else(|| panic!("missing node {id}"))
        };
        assert_eq!(node("host").label, "panel-host");
        assert_eq!(node("host").kind, "host");
        assert_eq!(node("iface:enp1s0").kind, "interface");
        assert_eq!(
            node("iface:enp1s0")
                .meta
                .get("addresses")
                .map(String::as_str),
            Some("192.0.2.10, fe80::1")
        );
        assert_eq!(
            node("iface:enp1s0").meta.get("mtu").map(String::as_str),
            Some("1500")
        );
        assert_eq!(
            node("iface:enp1s0").meta.get("state").map(String::as_str),
            Some("up")
        );
        assert_eq!(
            node("iface:enp1s0")
                .meta
                .get("speed_mbps")
                .map(String::as_str),
            Some("1000")
        );
        assert_eq!(node("iface:enp1s0").status, "up");

        let bridge_net = node("docker_network:0123456789ab");
        assert_eq!(bridge_net.kind, "docker_network");
        assert_eq!(bridge_net.label, "bridge");
        assert_eq!(
            bridge_net.meta.get("driver").map(String::as_str),
            Some("bridge")
        );
        assert_eq!(
            bridge_net.meta.get("subnet").map(String::as_str),
            Some("172.17.0.0/16")
        );
        assert_eq!(
            bridge_net.meta.get("internal").map(String::as_str),
            Some("false")
        );
        assert_eq!(node("docker_network:aaaaaaaaaaaa").label, "host");

        let web = node("container:111111111111");
        assert_eq!(web.kind, "container");
        assert_eq!(web.label, "web");
        assert_eq!(web.status, "running");
        assert_eq!(
            web.meta.get("image").map(String::as_str),
            Some("nginx:1.27")
        );
        assert_eq!(
            web.meta.get("status").map(String::as_str),
            Some("Up 2 hours")
        );
        assert_eq!(web.meta.get("project").map(String::as_str), Some("shop"));
        let db = node("container:333333333333");
        assert_eq!(db.status, "exited");

        let has_edge = |from: &str, to: &str, kind: &str, label: Option<&str>| {
            resp.edges.iter().any(|e| {
                e.from == from && e.to == to && e.kind == kind && e.label.as_deref() == label
            })
        };
        for name in ["enp1s0", "docker0", "br-abcdef012345"] {
            assert!(has_edge(
                "host",
                &format!("iface:{name}"),
                "has_interface",
                None
            ));
        }
        assert!(has_edge(
            "iface:docker0",
            "docker_network:0123456789ab",
            "bridge",
            None
        ));
        assert!(has_edge(
            "iface:br-abcdef012345",
            "docker_network:abcdef012345",
            "bridge",
            None
        ));
        assert!(has_edge(
            "container:111111111111",
            "docker_network:abcdef012345",
            "attached",
            None
        ));
        assert!(has_edge(
            "container:333333333333",
            "docker_network:0123456789ab",
            "attached",
            None
        ));
        assert!(has_edge("container:222222222222", "host", "host", None));
        assert!(has_edge(
            "host",
            "container:111111111111",
            "publish",
            Some("0.0.0.0:8080 -> 80/tcp")
        ));
        assert!(has_edge(
            "host",
            "container:111111111111",
            "publish",
            Some("127.0.0.1:8081 -> 80/tcp")
        ));

        let edge_ids: BTreeSet<&str> = resp.edges.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(edge_ids.len(), resp.edges.len());
        let node_ids: BTreeSet<&str> = resp.nodes.iter().map(|n| n.id.as_str()).collect();
        for edge in &resp.edges {
            assert!(node_ids.contains(edge.from.as_str()), "{}", edge.from);
            assert!(node_ids.contains(edge.to.as_str()), "{}", edge.to);
        }
    }

    #[test]
    fn builds_topology_from_docker_inspect_json_fixtures() {
        use super::super::docker::{
            merge_containers, parse_container_inspect, parse_network_inspect, parse_ps_json,
        };

        let networks = parse_network_inspect(
            r#"[{
                "Id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "Name": "bridge",
                "Driver": "bridge",
                "Internal": false,
                "Options": {"com.docker.network.bridge.name": "docker0"},
                "IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}
            }]"#,
        );
        let ps = parse_ps_json(
            r#"{"ID":"111111111111","Names":"web","Image":"nginx:1.27","State":"running","Status":"Up 2 hours","Labels":"com.docker.compose.project=shop","Networks":"bridge"}"#,
        );
        let inspect = parse_container_inspect(
            r#"[{
                "Id": "1111111111111111111111111111111111111111111111111111111111111111",
                "Name": "/web",
                "Config": {"Image": "nginx:1.27", "Labels": {}},
                "State": {"Status": "running", "Running": true},
                "HostConfig": {"NetworkMode": "bridge"},
                "NetworkSettings": {
                    "Networks": {"bridge": {}},
                    "Ports": {"80/tcp": [{"HostIp": "", "HostPort": "8080"}]}
                }
            }]"#,
        );
        let containers = merge_containers(ps, inspect);
        assert_eq!(containers.len(), 1);
        assert_eq!(containers[0].project.as_deref(), Some("shop"));
        let resp = build_topology(
            "host",
            &[iface("docker0", &["172.17.0.1"], "up", None)],
            &networks,
            &containers,
            Vec::new(),
            42,
        );
        assert!(resp.edges.iter().any(|e| {
            e.from == "container:111111111111"
                && e.to == "docker_network:0123456789ab"
                && e.kind == "attached"
        }));
        assert!(resp.edges.iter().any(|e| {
            e.from == "host"
                && e.to == "container:111111111111"
                && e.kind == "publish"
                && e.label.as_deref() == Some("0.0.0.0:8080 -> 80/tcp")
        }));
        let web = resp
            .nodes
            .iter()
            .find(|n| n.id == "container:111111111111")
            .unwrap();
        assert_eq!(web.meta.get("project").map(String::as_str), Some("shop"));
        assert_eq!(
            web.meta.get("status").map(String::as_str),
            Some("Up 2 hours")
        );
    }
}
