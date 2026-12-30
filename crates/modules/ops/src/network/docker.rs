//! Docker CLI collectors and pure parsers for network topology and ports.

use std::net::IpAddr;
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::process::Command;

const MAX_NETWORKS: usize = 128;
const MAX_CONTAINERS: usize = 256;
const MAX_PORTS_PER_CONTAINER: usize = 64;
const MAX_SUBNETS: usize = 8;
const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const DOCKER_TIMEOUT_SECS: u64 = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerNetworkInfo {
    pub id: String,
    pub name: String,
    pub driver: String,
    pub internal: bool,
    pub bridge_name: Option<String>,
    pub subnets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerPortBinding {
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: u16,
    pub proto: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerNetwork {
    pub name: String,
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerContainerInfo {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub project: Option<String>,
    pub network_mode: Option<String>,
    pub networks: Vec<ContainerNetwork>,
    pub ports: Vec<DockerPortBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsContainer {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub project: Option<String>,
    pub networks: Vec<String>,
}

pub fn shorten_id(id: &str) -> String {
    id.chars().take(12).collect()
}

fn valid_docker_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn clean(s: &str, max: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max {
        trimmed.to_string()
    } else {
        trimmed.chars().take(max).collect()
    }
}

fn json_items(value: &Value) -> Vec<&Value> {
    if let Some(items) = value.as_array() {
        items.iter().collect()
    } else if value.is_object() {
        vec![value]
    } else {
        Vec::new()
    }
}

fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn project_from_labels(labels: &Value) -> Option<String> {
    let map = labels.as_object()?;
    let value = map
        .get("com.docker.compose.project")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(clean(value, 128))
}

fn project_from_label_string(labels: &str) -> Option<String> {
    for pair in labels.split(',') {
        if let Some((key, value)) = pair.split_once('=')
            && key.trim() == "com.docker.compose.project"
        {
            let value = value.trim();
            if !value.is_empty() {
                return Some(clean(value, 128));
            }
        }
    }
    None
}

fn normalize_proto(raw: &str) -> String {
    let p = raw.trim().to_ascii_lowercase();
    if p.is_empty() {
        "tcp".into()
    } else if p.len() <= 8 && p.chars().all(|c| c.is_ascii_alphanumeric()) {
        p
    } else {
        "tcp".into()
    }
}

fn scalar_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_ports_object(value: &Value) -> Vec<DockerPortBinding> {
    let Some(map) = value.as_object() else {
        return Vec::new();
    };
    let mut out: Vec<DockerPortBinding> = Vec::new();
    for (key, val) in map {
        let (port_part, proto_part) = key.split_once('/').unwrap_or((key.as_str(), "tcp"));
        let Ok(container_port) = port_part.trim().parse::<u16>() else {
            continue;
        };
        if container_port == 0 {
            continue;
        }
        let proto = normalize_proto(proto_part);
        let bindings: Vec<&Value> = if let Some(items) = val.as_array() {
            items.iter().collect()
        } else if val.is_object() {
            vec![val]
        } else {
            continue;
        };
        for item in bindings {
            if !item.is_object() {
                continue;
            }
            let Some(host_port_raw) = item.get("HostPort").and_then(scalar_string) else {
                continue;
            };
            let Ok(host_port) = host_port_raw.parse::<u16>() else {
                continue;
            };
            if host_port == 0 {
                continue;
            }
            let host_ip_raw = item
                .get("HostIp")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let host_ip = if host_ip_raw.is_empty() {
                "0.0.0.0".to_string()
            } else {
                match host_ip_raw.parse::<IpAddr>() {
                    Ok(ip) => ip.to_string(),
                    Err(_) => continue,
                }
            };
            let duplicate = out.iter().any(|b| {
                b.proto == proto
                    && b.host_ip == host_ip
                    && b.host_port == host_port
                    && b.container_port == container_port
            });
            if duplicate {
                continue;
            }
            out.push(DockerPortBinding {
                host_ip,
                host_port,
                container_port,
                proto: proto.clone(),
            });
            if out.len() >= MAX_PORTS_PER_CONTAINER {
                return out;
            }
        }
    }
    out
}

fn parse_hostconfig_ports(container: &Value) -> Vec<DockerPortBinding> {
    container
        .get("HostConfig")
        .and_then(|h| h.get("PortBindings"))
        .map(parse_ports_object)
        .unwrap_or_default()
}

fn parse_inspect_networks(container: &Value) -> Vec<ContainerNetwork> {
    let Some(map) = container
        .get("NetworkSettings")
        .and_then(|n| n.get("Networks"))
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    let mut out: Vec<ContainerNetwork> = Vec::new();
    for (name, value) in map {
        let name = clean(name, 128);
        if name.is_empty() || out.iter().any(|n| n.name == name) {
            continue;
        }
        let id = value
            .get("NetworkID")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && valid_docker_id(s))
            .map(|s| clean(s, 128));
        out.push(ContainerNetwork { name, id });
        if out.len() >= MAX_NETWORKS {
            break;
        }
    }
    out
}

pub fn parse_ps_json(text: &str) -> Vec<PsContainer> {
    let mut out = Vec::new();
    for line in text.lines() {
        if out.len() >= MAX_CONTAINERS {
            break;
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(id) = str_field(&value, "ID").filter(|id| valid_docker_id(id)) else {
            continue;
        };
        let name = str_field(&value, "Names")
            .map(|n| {
                n.split(',')
                    .next()
                    .unwrap_or(n)
                    .trim()
                    .trim_start_matches('/')
            })
            .filter(|n| !n.is_empty())
            .map(|n| clean(n, 128))
            .unwrap_or_else(|| shorten_id(id));
        let image = str_field(&value, "Image")
            .map(|s| clean(s, 256))
            .unwrap_or_default();
        let state = str_field(&value, "State")
            .map(|s| clean(s, 32))
            .unwrap_or_else(|| "unknown".into());
        let status = str_field(&value, "Status")
            .map(|s| clean(s, 128))
            .unwrap_or_else(|| state.clone());
        let project = value
            .get("Labels")
            .and_then(Value::as_str)
            .and_then(project_from_label_string);
        let networks = value
            .get("Networks")
            .and_then(Value::as_str)
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
                    .take(MAX_NETWORKS)
                    .map(|n| clean(n, 128))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        out.push(PsContainer {
            id: id.to_string(),
            name,
            image,
            state,
            status,
            project,
            networks,
        });
    }
    out
}

pub fn parse_network_inspect(text: &str) -> Vec<DockerNetworkInfo> {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in json_items(&value) {
        if out.len() >= MAX_NETWORKS {
            break;
        }
        let Some(id) = str_field(item, "Id").filter(|id| valid_docker_id(id)) else {
            continue;
        };
        let id = clean(id, 128);
        let name = str_field(item, "Name")
            .map(|s| clean(s, 128))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| shorten_id(&id));
        let driver = str_field(item, "Driver")
            .map(|s| clean(s, 64))
            .unwrap_or_else(|| "unknown".into());
        let internal = item
            .get("Internal")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let bridge_name = item
            .get("Options")
            .and_then(|o| o.get("com.docker.network.bridge.name"))
            .and_then(Value::as_str)
            .map(|s| clean(s, 64))
            .filter(|s| !s.is_empty());
        let mut subnets: Vec<String> = Vec::new();
        if let Some(configs) = item
            .get("IPAM")
            .and_then(|i| i.get("Config"))
            .and_then(Value::as_array)
        {
            for cfg in configs {
                if subnets.len() >= MAX_SUBNETS {
                    break;
                }
                if let Some(subnet) = cfg
                    .get("Subnet")
                    .and_then(Value::as_str)
                    .map(|s| clean(s, 64))
                    .filter(|s| !s.is_empty())
                    && !subnets.contains(&subnet)
                {
                    subnets.push(subnet);
                }
            }
        }
        out.push(DockerNetworkInfo {
            id,
            name,
            driver,
            internal,
            bridge_name,
            subnets,
        });
    }
    out
}

pub fn parse_container_inspect(text: &str) -> Vec<DockerContainerInfo> {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in json_items(&value) {
        if out.len() >= MAX_CONTAINERS {
            break;
        }
        let Some(id) = str_field(item, "Id").filter(|id| valid_docker_id(id)) else {
            continue;
        };
        let id = clean(id, 128);
        let name = str_field(item, "Name")
            .map(|n| clean(n.trim_start_matches('/'), 128))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| shorten_id(&id));
        let image = item
            .get("Config")
            .and_then(|c| c.get("Image"))
            .and_then(Value::as_str)
            .map(|s| clean(s, 256))
            .unwrap_or_default();
        let project = item
            .get("Config")
            .and_then(|c| c.get("Labels"))
            .and_then(project_from_labels);
        let state = item
            .get("State")
            .and_then(|s| s.get("Status"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| clean(s, 32))
            .or_else(|| {
                item.get("State")
                    .and_then(|s| s.get("Running"))
                    .and_then(Value::as_bool)
                    .map(|running| if running { "running" } else { "exited" }.to_string())
            })
            .unwrap_or_else(|| "unknown".into());
        let status = state.clone();
        let network_mode = item
            .get("HostConfig")
            .and_then(|h| h.get("NetworkMode"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| clean(s, 64));
        let networks = parse_inspect_networks(item);
        let has_ports_key = item
            .get("NetworkSettings")
            .and_then(|n| n.get("Ports"))
            .is_some();
        let ports = if has_ports_key {
            let ports_value = item
                .get("NetworkSettings")
                .and_then(|n| n.get("Ports"))
                .unwrap_or(&Value::Null);
            if ports_value.is_null() {
                parse_hostconfig_ports(item)
            } else {
                parse_ports_object(ports_value)
            }
        } else {
            parse_hostconfig_ports(item)
        };
        out.push(DockerContainerInfo {
            id,
            name,
            image,
            state,
            status,
            project,
            network_mode,
            networks,
            ports,
        });
    }
    out
}

fn ids_match(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    !short.is_empty() && long.starts_with(short)
}

pub fn merge_containers(
    ps: Vec<PsContainer>,
    inspect: Vec<DockerContainerInfo>,
) -> Vec<DockerContainerInfo> {
    let mut used = vec![false; ps.len()];
    let mut out = Vec::new();
    for mut container in inspect {
        if let Some(idx) = ps
            .iter()
            .enumerate()
            .find(|(i, p)| !used[*i] && ids_match(&container.id, &p.id))
            .map(|(i, _)| i)
        {
            used[idx] = true;
            let p = &ps[idx];
            let short = shorten_id(&container.id);
            if container.name == short && !p.name.is_empty() {
                container.name = p.name.clone();
            }
            if container.image.is_empty() {
                container.image = p.image.clone();
            }
            if container.state == "unknown" && !p.state.is_empty() {
                container.state = p.state.clone();
            }
            if container.status == container.state && !p.status.is_empty() {
                container.status = p.status.clone();
            }
            if container.project.is_none() {
                container.project = p.project.clone();
            }
            if container.networks.is_empty() && !p.networks.is_empty() {
                container.networks = p
                    .networks
                    .iter()
                    .map(|name| ContainerNetwork {
                        name: name.clone(),
                        id: None,
                    })
                    .collect();
            }
        }
        out.push(container);
    }
    for (idx, p) in ps.into_iter().enumerate() {
        if used[idx] {
            continue;
        }
        let state = if p.state.is_empty() {
            "unknown".to_string()
        } else {
            p.state.clone()
        };
        let status = if p.status.is_empty() {
            state.clone()
        } else {
            p.status
        };
        out.push(DockerContainerInfo {
            id: p.id,
            name: p.name,
            image: p.image,
            state,
            status,
            project: p.project,
            network_mode: None,
            networks: p
                .networks
                .into_iter()
                .map(|name| ContainerNetwork { name, id: None })
                .collect(),
            ports: Vec::new(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    out.truncate(MAX_CONTAINERS);
    out
}

fn friendly_docker_error(err: &str) -> String {
    if err.contains("Cannot connect to the Docker daemon")
        || err.contains("connection refused")
        || err.contains("Is the docker daemon running")
    {
        "Docker не запущен или недоступен. Проверьте службу docker и доступ пользователя admin к /var/run/docker.sock.".into()
    } else if err.contains("Docker не установлен") || err.contains("docker недоступен")
    {
        "Docker не установлен на сервере.".into()
    } else {
        let trimmed = err.trim();
        if trimmed.is_empty() {
            "Docker недоступен.".into()
        } else {
            trimmed.chars().take(300).collect()
        }
    }
}

async fn docker_output(args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("docker");
    cmd.args(args).kill_on_drop(true).stdin(Stdio::null());
    let out = tokio::time::timeout(Duration::from_secs(DOCKER_TIMEOUT_SECS), cmd.output())
        .await
        .map_err(|_| format!("Docker не ответил за {DOCKER_TIMEOUT_SECS} секунд"))?
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "Docker не установлен на сервере.".to_string()
            } else {
                format!("docker недоступен: {e}")
            }
        })?;
    if out.status.success() {
        if out.stdout.len() > MAX_OUTPUT_BYTES {
            return Err("Вывод Docker слишком большой.".into());
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            format!("docker завершился с кодом {:?}", out.status.code())
        } else {
            stderr
        })
    }
}

pub async fn collect_networks() -> (Vec<DockerNetworkInfo>, Option<String>) {
    let raw = match docker_output(&["network", "ls", "-q"]).await {
        Ok(raw) => raw,
        Err(err) => return (Vec::new(), Some(friendly_docker_error(&err))),
    };
    let ids: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|line| valid_docker_id(line))
        .take(MAX_NETWORKS)
        .map(str::to_string)
        .collect();
    if ids.is_empty() {
        return (Vec::new(), None);
    }
    let mut args: Vec<&str> = Vec::with_capacity(ids.len() + 2);
    args.push("network");
    args.push("inspect");
    for id in &ids {
        args.push(id);
    }
    match docker_output(&args).await {
        Ok(raw) => (parse_network_inspect(&raw), None),
        Err(err) => (Vec::new(), Some(friendly_docker_error(&err))),
    }
}

pub async fn collect_containers() -> (Vec<DockerContainerInfo>, Vec<String>) {
    let raw = match docker_output(&["ps", "-a", "--format", "{{json .}}"]).await {
        Ok(raw) => raw,
        Err(err) => return (Vec::new(), vec![friendly_docker_error(&err)]),
    };
    let ps = parse_ps_json(&raw);
    let ids: Vec<String> = ps
        .iter()
        .filter(|p| valid_docker_id(&p.id))
        .take(MAX_CONTAINERS)
        .map(|p| p.id.clone())
        .collect();
    let mut warnings = Vec::new();
    let inspect = if ids.is_empty() {
        Vec::new()
    } else {
        let mut args: Vec<&str> = Vec::with_capacity(ids.len() + 1);
        args.push("inspect");
        for id in &ids {
            args.push(id);
        }
        match docker_output(&args).await {
            Ok(raw) => parse_container_inspect(&raw),
            Err(err) => {
                warnings.push(format!("Docker inspect: {}", friendly_docker_error(&err)));
                Vec::new()
            }
        }
    };
    (merge_containers(ps, inspect), warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_ps_json_lines() {
        let text = concat!(
            r#"{"ID":"111111111111","Names":"web","Image":"nginx:1.27","State":"running","Status":"Up 2 hours","Labels":"com.docker.compose.project=shop,com.docker.compose.service=web","Networks":"app_net"}"#,
            "\n",
            r#"{"ID":"222222222222","Names":"agent","Image":"busybox","State":"exited","Status":"Exited (0)","Labels":"","Networks":"host"}"#,
            "\nnot-json\n"
        );
        let ps = parse_ps_json(text);
        assert_eq!(ps.len(), 2);
        assert_eq!(ps[0].id, "111111111111");
        assert_eq!(ps[0].name, "web");
        assert_eq!(ps[0].project.as_deref(), Some("shop"));
        assert_eq!(ps[0].networks, vec!["app_net"]);
        assert_eq!(ps[1].project, None);
        assert_eq!(ps[1].state, "exited");
    }

    #[test]
    fn parses_network_inspect_fixture() {
        let text = r#"[
          {
            "Id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "Name": "bridge",
            "Driver": "bridge",
            "Internal": false,
            "Options": {"com.docker.network.bridge.name": "docker0"},
            "IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}
          },
          {
            "Id": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "Name": "app_net",
            "Driver": "bridge",
            "Internal": true,
            "Options": {},
            "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]}
          }
        ]"#;
        let networks = parse_network_inspect(text);
        assert_eq!(networks.len(), 2);
        assert_eq!(networks[0].name, "bridge");
        assert_eq!(networks[0].bridge_name.as_deref(), Some("docker0"));
        assert_eq!(networks[0].subnets, vec!["172.17.0.0/16"]);
        assert!(!networks[0].internal);
        assert_eq!(networks[1].name, "app_net");
        assert!(networks[1].internal);
        assert!(networks[1].bridge_name.is_none());
    }

    #[test]
    fn parses_container_inspect_fixture() {
        let text = r#"[
          {
            "Id": "1111111111111111111111111111111111111111111111111111111111111111",
            "Name": "/web",
            "Config": {
              "Image": "nginx:1.27",
              "Labels": {"com.docker.compose.project": "shop"}
            },
            "State": {"Status": "running", "Running": true},
            "HostConfig": {
              "NetworkMode": "app_net",
              "PortBindings": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}
            },
            "NetworkSettings": {
              "Networks": {
                "app_net": {"NetworkID": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"}
              },
              "Ports": {
                "80/tcp": [
                  {"HostIp": "0.0.0.0", "HostPort": "8080"},
                  {"HostIp": "", "HostPort": "8081"}
                ]
              }
            }
          },
          {
            "Id": "2222222222222222222222222222222222222222222222222222222222222222",
            "Name": "/agent",
            "Config": {"Image": "busybox", "Labels": {}},
            "State": {"Status": "running", "Running": true},
            "HostConfig": {"NetworkMode": "host"},
            "NetworkSettings": {"Networks": {"host": {}}, "Ports": {}}
          }
        ]"#;
        let containers = parse_container_inspect(text);
        assert_eq!(containers.len(), 2);
        let web = &containers[0];
        assert_eq!(web.name, "web");
        assert_eq!(web.image, "nginx:1.27");
        assert_eq!(web.state, "running");
        assert_eq!(web.project.as_deref(), Some("shop"));
        assert_eq!(web.network_mode.as_deref(), Some("app_net"));
        assert_eq!(web.networks.len(), 1);
        assert_eq!(web.networks[0].name, "app_net");
        assert!(web.networks[0].id.is_some());
        assert_eq!(web.ports.len(), 2);
        assert_eq!(web.ports[0].host_ip, "0.0.0.0");
        assert_eq!(web.ports[0].host_port, 8080);
        assert_eq!(web.ports[0].container_port, 80);
        assert_eq!(web.ports[0].proto, "tcp");
        // Empty HostIp in Docker means all interfaces.
        assert_eq!(web.ports[1].host_ip, "0.0.0.0");
        assert_eq!(web.ports[1].host_port, 8081);

        let agent = &containers[1];
        assert_eq!(agent.network_mode.as_deref(), Some("host"));
        assert!(agent.ports.is_empty());
    }
}
