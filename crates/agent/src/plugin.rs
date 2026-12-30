//! Out-of-process plugins: executable directories under `<data_dir>/plugins` with a
//! `plugin.json` manifest, invoked one-shot with line-delimited JSON-RPC over stdio.
//! Plugins run as the unprivileged agent user (never root) with a minimal environment.

use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};
use trihelm_protocol::{
    PluginCallRequest, PluginCallResponse, PluginInfo, PluginListResponse, PluginManifest,
    PluginMethod,
};

const MAX_REQUEST_BYTES: usize = 256 * 1024;
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const MIN_TIMEOUT_MS: u64 = 100;
const MAX_TIMEOUT_MS: u64 = 30_000;
const ERROR_TAIL_CHARS: usize = 400;

#[derive(Debug)]
pub enum PluginError {
    Invalid(String),
    NotFound(String),
    Timeout(String),
    Failed(String),
}

impl fmt::Display for PluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PluginError::Invalid(m)
            | PluginError::NotFound(m)
            | PluginError::Timeout(m)
            | PluginError::Failed(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for PluginError {}

pub fn plugins_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("plugins")
}

fn valid_plugin_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn valid_method_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

fn clean_text(value: &str, max_chars: usize, field: &str) -> Result<String, PluginError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > max_chars
        || trimmed.chars().any(char::is_control)
    {
        return Err(PluginError::Invalid(format!(
            "некорректное поле {field}: 1–{max_chars} символов без управляющих символов"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_manifest(
    plugin_dir: &Path,
    manifest: PluginManifest,
) -> Result<(PluginInfo, PathBuf, Duration), PluginError> {
    if !valid_plugin_id(&manifest.id) {
        return Err(PluginError::Invalid(format!(
            "некорректный id плагина: {}",
            manifest.id
        )));
    }
    let name = clean_text(&manifest.name, 64, "name")?;
    let version = clean_text(&manifest.version, 32, "version")?;
    let description = if manifest.description.trim().is_empty() {
        String::new()
    } else {
        let trimmed = manifest.description.trim();
        if trimmed.chars().count() > 500 || trimmed.chars().any(char::is_control) {
            return Err(PluginError::Invalid(
                "описание плагина должно быть до 500 символов без управляющих символов".into(),
            ));
        }
        trimmed.to_string()
    };
    if manifest.executable.is_empty() || manifest.executable.len() > 256 {
        return Err(PluginError::Invalid("некорректный executable".into()));
    }
    let exe_rel = Path::new(&manifest.executable);
    if exe_rel.is_absolute()
        || exe_rel
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(PluginError::Invalid(
            "executable должен быть относительным путём внутри каталога плагина".into(),
        ));
    }
    if manifest.args.len() > 16
        || manifest
            .args
            .iter()
            .any(|a| a.len() > 256 || a.contains('\0'))
    {
        return Err(PluginError::Invalid(
            "args: не больше 16 аргументов до 256 байт".into(),
        ));
    }
    let timeout_ms = manifest.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(PluginError::Invalid(format!(
            "timeout_ms должен быть в диапазоне {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}"
        )));
    }
    if manifest.methods.is_empty() || manifest.methods.len() > 32 {
        return Err(PluginError::Invalid(
            "нужно от 1 до 32 методов плагина".into(),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut methods = Vec::with_capacity(manifest.methods.len());
    for method in manifest.methods {
        if !valid_method_name(&method.name) {
            return Err(PluginError::Invalid(format!(
                "некорректное имя метода: {}",
                method.name
            )));
        }
        if !seen.insert(method.name.clone()) {
            return Err(PluginError::Invalid(format!(
                "метод указан дважды: {}",
                method.name
            )));
        }
        let method_description = if method.description.trim().is_empty() {
            String::new()
        } else {
            let trimmed = method.description.trim();
            if trimmed.chars().count() > 256 || trimmed.chars().any(char::is_control) {
                return Err(PluginError::Invalid(
                    "описание метода должно быть до 256 символов без управляющих символов".into(),
                ));
            }
            trimmed.to_string()
        };
        methods.push(PluginMethod {
            name: method.name,
            description: method_description,
            read_only: method.read_only,
        });
    }

    let canonical_dir = std::fs::canonicalize(plugin_dir)
        .map_err(|e| PluginError::Invalid(format!("каталог плагина недоступен: {e}")))?;
    let exe_path = std::fs::canonicalize(plugin_dir.join(exe_rel))
        .map_err(|e| PluginError::Invalid(format!("executable плагина не найден: {e}")))?;
    if !exe_path.starts_with(&canonical_dir) || exe_path == canonical_dir {
        return Err(PluginError::Invalid(
            "executable выходит за пределы каталога плагина".into(),
        ));
    }
    let meta = std::fs::metadata(&exe_path)
        .map_err(|e| PluginError::Invalid(format!("executable недоступен: {e}")))?;
    if !meta.is_file() {
        return Err(PluginError::Invalid(
            "executable не является обычным файлом".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(PluginError::Invalid(
                "файл плагина не исполняемый (chmod +x)".into(),
            ));
        }
    }
    let info = PluginInfo {
        id: manifest.id,
        name,
        version,
        description,
        methods,
    };
    Ok((info, exe_path, Duration::from_millis(timeout_ms)))
}

fn load_dir(
    plugin_dir: &Path,
) -> Result<(PluginInfo, PluginManifest, PathBuf, Duration), PluginError> {
    let manifest_path = plugin_dir.join("plugin.json");
    let text = std::fs::read_to_string(&manifest_path)
        .map_err(|e| PluginError::Invalid(format!("plugin.json не прочитан: {e}")))?;
    let manifest: PluginManifest = serde_json::from_str(&text)
        .map_err(|e| PluginError::Invalid(format!("plugin.json некорректен: {e}")))?;
    let (info, exe, timeout) = validate_manifest(plugin_dir, manifest.clone())?;
    Ok((info, manifest, exe, timeout))
}

/// Discover valid plugins and collect warnings for broken directories without failing the
/// whole list.
pub fn list_plugins(data_dir: &Path) -> PluginListResponse {
    let dir = plugins_dir(data_dir);
    let mut response = PluginListResponse::default();
    let Ok(read) = std::fs::read_dir(&dir) else {
        return response;
    };
    let mut entries: Vec<_> = read.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        match load_dir(&path) {
            Ok((info, _, _, _)) => response.plugins.push(info),
            Err(e) => response
                .warnings
                .push(format!("{}: {e}", entry.file_name().to_string_lossy())),
        }
    }
    response.plugins.sort_by(|a, b| a.id.cmp(&b.id));
    response
}

fn find_plugin(
    data_dir: &Path,
    id: &str,
) -> Result<(PluginInfo, PluginManifest, PathBuf, PathBuf, Duration), PluginError> {
    if !valid_plugin_id(id) {
        return Err(PluginError::Invalid(format!(
            "некорректный id плагина: {id}"
        )));
    }
    let plugin_dir = plugins_dir(data_dir).join(id);
    if !plugin_dir.is_dir() {
        return Err(PluginError::NotFound(format!("плагин не найден: {id}")));
    }
    let (info, manifest, exe, timeout) = load_dir(&plugin_dir)?;
    if info.id != id {
        return Err(PluginError::Invalid(format!(
            "id в plugin.json ({}) не совпадает с каталогом ({id})",
            info.id
        )));
    }
    Ok((info, manifest, exe, plugin_dir, timeout))
}

pub fn method_info(
    data_dir: &Path,
    plugin: &str,
    method: &str,
) -> Result<PluginMethod, PluginError> {
    let (info, _, _, _, _) = find_plugin(data_dir, plugin)?;
    info.methods
        .into_iter()
        .find(|m| m.name == method)
        .ok_or_else(|| {
            PluginError::NotFound(format!("метод {method} не найден у плагина {plugin}"))
        })
}

fn error_tail(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut out: String = trimmed
        .chars()
        .rev()
        .take(ERROR_TAIL_CHARS)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if trimmed.chars().count() > ERROR_TAIL_CHARS {
        out.insert(0, '…');
    }
    out
}

/// Invoke one plugin method. The permission/step-up check is performed by the RPC layer
/// using [`method_info`] before calling this function.
pub async fn call_plugin(
    data_dir: &Path,
    req: &PluginCallRequest,
) -> Result<PluginCallResponse, PluginError> {
    let (_info, manifest, exe, plugin_dir, timeout) = find_plugin(data_dir, &req.plugin)?;
    if !manifest.methods.iter().any(|m| m.name == req.method) {
        return Err(PluginError::NotFound(format!(
            "метод {} не найден у плагина {}",
            req.method, req.plugin
        )));
    }
    let payload = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": req.method,
        "params": req.params,
    }))
    .map_err(|e| PluginError::Invalid(format!("не удалось сериализовать запрос: {e}")))?;
    if payload.len() > MAX_REQUEST_BYTES {
        return Err(PluginError::Invalid(format!(
            "параметры вызова превышают {} КиБ",
            MAX_REQUEST_BYTES / 1024
        )));
    }
    use std::process::Stdio;
    let mut cmd = tokio::process::Command::new(&exe);
    cmd.args(&manifest.args)
        .current_dir(&plugin_dir)
        .env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()),
        )
        .env("HOME", &plugin_dir)
        .env("LC_ALL", "C.UTF-8")
        .env("TRIHELM_PLUGIN_ID", &manifest.id)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| PluginError::Failed(format!("не удалось запустить плагин: {e}")))?;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill().await;
        return Err(PluginError::Failed(
            "не удалось открыть stdin плагина".into(),
        ));
    };
    let writer = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let _ = stdin.write_all(&payload).await;
        let _ = stdin.write_all(b"\n").await;
        let _ = stdin.shutdown().await;
    });
    let output = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| {
            PluginError::Timeout(format!(
                "плагин {} не ответил за {} мс",
                req.plugin,
                timeout.as_millis()
            ))
        })?;
    let _ = writer.await;
    let output =
        output.map_err(|e| PluginError::Failed(format!("ошибка ожидания плагина: {e}")))?;
    if output.stdout.len() > MAX_OUTPUT_BYTES {
        return Err(PluginError::Failed(format!(
            "ответ плагина превышает {} КиБ",
            MAX_OUTPUT_BYTES / 1024
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let line = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let parsed: Result<Value, _> = serde_json::from_str(line);
    let value = match parsed {
        Ok(v) => v,
        Err(e) => {
            let mut msg = format!("плагин вернул некорректный JSON: {e}");
            let tail = error_tail(&stderr);
            if !tail.is_empty() {
                msg.push_str(&format!("; stderr: {tail}"));
            }
            return Err(PluginError::Failed(msg));
        }
    };
    if let Some(error) = value.get("error") {
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("плагин вернул ошибку");
        return Err(PluginError::Failed(format!(
            "плагин {}: {message}",
            req.plugin
        )));
    }
    let Some(result) = value.get("result") else {
        return Err(PluginError::Failed(
            "в ответе плагина нет поля result".into(),
        ));
    };
    if !output.status.success() {
        let tail = error_tail(&stderr);
        return Err(PluginError::Failed(format!(
            "плагин завершился с ошибкой{}{}",
            output
                .status
                .code()
                .map(|c| format!(" ({c})"))
                .unwrap_or_default(),
            if tail.is_empty() {
                String::new()
            } else {
                format!(": {tail}")
            }
        )));
    }
    Ok(PluginCallResponse {
        plugin: req.plugin.clone(),
        method: req.method.clone(),
        result: result.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_manifest(dir: &Path, manifest: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("plugin.json"), manifest).unwrap();
    }

    fn write_exec(dir: &Path, name: &str, body: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    #[test]
    fn manifest_validation_and_discovery_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let demo = plugins_dir(data).join("demo");
        write_exec(
            &demo,
            "run.sh",
            "#!/bin/sh\nIFS= read -r line\nprintf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\\n'\n",
        );
        write_manifest(
            &demo,
            r#"{"id":"demo","name":"Demo","version":"1.0.0","description":"Test plugin","executable":"run.sh","timeout_ms":1000,"methods":[{"name":"greet","description":"Say hi","read_only":true},{"name":"sync","read_only":false}]}"#,
        );
        let bad = plugins_dir(data).join("broken");
        write_manifest(&bad, r#"{"id":"broken"}"#);
        let escape = plugins_dir(data).join("escape");
        write_exec(&escape, "run.sh", "#!/bin/sh\necho ok\n");
        write_manifest(
            &escape,
            r#"{"id":"escape","name":"Escape","version":"1","executable":"../demo/run.sh","methods":[{"name":"x","read_only":true}]}"#,
        );

        let listed = list_plugins(data);
        assert_eq!(listed.plugins.len(), 1);
        assert_eq!(listed.plugins[0].id, "demo");
        assert_eq!(listed.plugins[0].methods.len(), 2);
        assert_eq!(listed.warnings.len(), 2);
        assert!(listed.warnings.iter().any(|w| w.contains("broken")));
        assert!(listed.warnings.iter().any(|w| w.contains("escape")));

        // Invalid direct requests.
        assert!(matches!(
            find_plugin(data, "../demo"),
            Err(PluginError::Invalid(_))
        ));
        assert!(matches!(
            find_plugin(data, "missing"),
            Err(PluginError::NotFound(_))
        ));
        let method = method_info(data, "demo", "greet").unwrap();
        assert!(method.read_only);
        assert!(matches!(
            method_info(data, "demo", "nope"),
            Err(PluginError::NotFound(_))
        ));

        // Duplicate methods, non-executable files and bad timeouts are rejected.
        let dup = plugins_dir(data).join("dup");
        write_exec(&dup, "run.sh", "#!/bin/sh\nexit 0\n");
        write_manifest(
            &dup,
            r#"{"id":"dup","name":"Dup","version":"1","executable":"run.sh","methods":[{"name":"x"},{"name":"x"}]}"#,
        );
        assert!(load_dir(&dup).is_err());
        let slow = plugins_dir(data).join("slow");
        write_exec(&slow, "run.sh", "#!/bin/sh\nexit 0\n");
        write_manifest(
            &slow,
            r#"{"id":"slow","name":"Slow","version":"1","executable":"run.sh","timeout_ms":99999,"methods":[{"name":"x"}]}"#,
        );
        assert!(load_dir(&slow).is_err());
        let noexec = plugins_dir(data).join("noexec");
        std::fs::create_dir_all(&noexec).unwrap();
        std::fs::write(noexec.join("run.sh"), "#!/bin/sh\n").unwrap();
        write_manifest(
            &noexec,
            r#"{"id":"noexec","name":"NoExec","version":"1","executable":"run.sh","methods":[{"name":"x"}]}"#,
        );
        #[cfg(unix)]
        assert!(load_dir(&noexec).is_err());
    }

    #[tokio::test]
    async fn one_shot_call_success_error_timeout_and_env_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let demo = plugins_dir(data).join("demo");
        write_exec(
            &demo,
            "ok.sh",
            "#!/bin/sh\nIFS= read -r line\nprintf '%s\\n' \"$line\" > request.log\nprintf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"plugin\":\"%s\",\"home\":\"%s\",\"args\":\"%s\"}}\\n' \"$TRIHELM_PLUGIN_ID\" \"$HOME\" \"$1\"\n",
        );
        write_manifest(
            &demo,
            r#"{"id":"demo","name":"Demo","version":"1","executable":"ok.sh","args":["one"],"timeout_ms":2000,"methods":[{"name":"greet","read_only":true},{"name":"fail","read_only":false},{"name":"sleep","read_only":false},{"name":"bad","read_only":false},{"name":"rpcerror","read_only":false}]}"#,
        );
        let response = call_plugin(
            data,
            &PluginCallRequest {
                plugin: "demo".into(),
                method: "greet".into(),
                params: json!({"name":"world"}),
            },
        )
        .await
        .unwrap();
        assert_eq!(response.result["plugin"], "demo");
        assert_eq!(
            response.result["home"],
            plugin_dir_canonical(&demo).to_string_lossy().as_ref()
        );
        assert_eq!(response.result["args"], "one");
        let log = std::fs::read_to_string(demo.join("request.log")).unwrap();
        let request: Value = serde_json::from_str(&log).unwrap();
        assert_eq!(request["method"], "greet");
        assert_eq!(request["params"]["name"], "world");

        // Unknown method at RPC layer.
        let err = call_plugin(
            data,
            &PluginCallRequest {
                plugin: "demo".into(),
                method: "nope".into(),
                params: Value::Null,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PluginError::NotFound(_)));

        // Replace executable with different behaviors to test error paths.
        let script = |body: &str| {
            write_exec(&demo, "ok.sh", body);
        };
        script(
            "#!/bin/sh\nIFS= read -r line\nprintf '{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-1,\"message\":\"boom\"}}\\n'\n",
        );
        let err = call_plugin(
            data,
            &PluginCallRequest {
                plugin: "demo".into(),
                method: "rpcerror".into(),
                params: Value::Null,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PluginError::Failed(m) if m.contains("boom")));

        script("#!/bin/sh\nIFS= read -r line\nprintf 'not-json\\n'\n");
        let err = call_plugin(
            data,
            &PluginCallRequest {
                plugin: "demo".into(),
                method: "bad".into(),
                params: Value::Null,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PluginError::Failed(m) if m.contains("JSON")));

        // Timeout kills the plugin quickly.
        write_manifest(
            &demo,
            r#"{"id":"demo","name":"Demo","version":"1","executable":"ok.sh","timeout_ms":150,"methods":[{"name":"sleep","read_only":false}]}"#,
        );
        script("#!/bin/sh\nsleep 5\n");
        let started = std::time::Instant::now();
        let err = call_plugin(
            data,
            &PluginCallRequest {
                plugin: "demo".into(),
                method: "sleep".into(),
                params: Value::Null,
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, PluginError::Timeout(ref m) if m.contains("150")),
            "{err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    fn plugin_dir_canonical(dir: &Path) -> PathBuf {
        std::fs::canonicalize(dir).unwrap()
    }
}
