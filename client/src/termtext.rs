//! Convert raw PTY bytes (with ANSI escapes, CR, backspace) into readable plain text,
//! and classify lines/tokens for syntax highlighting in the terminal view.

/// Visual category of a highlighted terminal range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Prompt,
    Command,
    Flag,
    Path,
    StringLit,
    Number,
    Key,
    Success,
    Error,
    Warn,
    Dim,
}

/// Strip ANSI/VT escape sequences and apply carriage return / backspace edits.
pub fn sanitize_terminal(bytes: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len().min(max_chars * 2));
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => {
                match chars.peek().copied() {
                    Some('[') => {
                        // CSI: skip until final byte 0x40..=0x7E.
                        chars.next();
                        while let Some(&c) = chars.peek() {
                            chars.next();
                            if ('\x40'..='\x7e').contains(&c) {
                                break;
                            }
                        }
                    }
                    Some(']') => {
                        // OSC: skip until BEL or ST (ESC \).
                        chars.next();
                        while let Some(c) = chars.next() {
                            if c == '\x07' {
                                break;
                            }
                            if c == '\x1b' && chars.peek() == Some(&'\\') {
                                chars.next();
                                break;
                            }
                        }
                    }
                    Some('(') | Some(')') | Some('*') | Some('+') => {
                        chars.next();
                        chars.next();
                    }
                    Some(_) => {
                        chars.next();
                    }
                    None => {}
                }
            }
            '\r' => {
                // CRLF is a plain newline; a lone CR overwrites the current line.
                if chars.peek() == Some(&'\n') {
                    chars.next();
                    out.push('\n');
                } else if let Some(pos) = out.rfind('\n') {
                    out.truncate(pos + 1);
                } else {
                    out.clear();
                }
            }
            '\x08' => {
                if !out.ends_with('\n') {
                    out.pop();
                }
            }
            '\n' => out.push('\n'),
            '\t' => out.push_str("    "),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    if out.chars().count() > max_chars {
        let skip = out.chars().count() - max_chars;
        let cut = out.char_indices().nth(skip).map(|(i, _)| i).unwrap_or(0);
        out = out[cut..].to_string();
        if let Some(pos) = out.find('\n') {
            out = out[pos + 1..].to_string();
        }
    }
    out
}

/// Byte ranges `(start, end, tone)` over `text`, sorted and non-overlapping.
/// Offsets are valid UTF-8 boundaries; the caller maps tones to palette colors.
pub fn highlight_terminal(text: &str) -> Vec<(usize, usize, Tone)> {
    let mut spans = Vec::new();
    let mut offset = 0usize;
    for segment in text.split_inclusive('\n') {
        let line = segment.trim_end_matches(['\n', '\r']);
        highlight_line(line, offset, &mut spans);
        offset += segment.len();
    }
    normalize_spans(text, spans)
}

fn normalize_spans(text: &str, mut spans: Vec<(usize, usize, Tone)>) -> Vec<(usize, usize, Tone)> {
    spans.sort_by_key(|(start, end, _)| (*start, *end));
    let mut out: Vec<(usize, usize, Tone)> = Vec::with_capacity(spans.len());
    let len = text.len();
    for (start, end, tone) in spans {
        if start >= end || end > len || !text.is_char_boundary(start) || !text.is_char_boundary(end)
        {
            continue;
        }
        if let Some((_, last_end, _)) = out.last()
            && start < *last_end
        {
            continue;
        }
        out.push((start, end, tone));
    }
    out
}

fn push(spans: &mut Vec<(usize, usize, Tone)>, start: usize, end: usize, tone: Tone) {
    if start < end {
        spans.push((start, end, tone));
    }
}

fn highlight_line(line: &str, base: usize, spans: &mut Vec<(usize, usize, Tone)>) {
    if line.trim().is_empty() {
        return;
    }
    if let Some(prompt_end) = shell_prompt_end(line) {
        push(spans, base, base + prompt_end, Tone::Prompt);
        highlight_command(&line[prompt_end..], base + prompt_end, spans);
        return;
    }
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    if trimmed.starts_with('#') {
        push(spans, base + indent, base + line.len(), Tone::Dim);
        return;
    }
    if let Some(rest) = trimmed.strip_prefix("● ") {
        let bullet_start = base + indent;
        let unit_start = bullet_start + "● ".len();
        let unit_len = rest
            .find(" - ")
            .or_else(|| rest.find(' '))
            .unwrap_or(rest.len());
        push(spans, bullet_start, bullet_start + "●".len(), Tone::Command);
        push(spans, unit_start, unit_start + unit_len, Tone::Command);
        push(spans, unit_start + unit_len, base + line.len(), Tone::Dim);
        return;
    }

    // Systemd-style `Key: value` rows (Loaded, Active, Main PID, Tasks, Memory).
    if let Some(colon) = line.find(':') {
        let key = &line[..colon];
        let key_lower = key.to_lowercase();
        if !key.is_empty()
            && key.len() <= 18
            && !key.contains("://")
            && !matches!(key_lower.as_str(), "ошибка" | "error" | "failed")
            && key
                .chars()
                .all(|c| c.is_alphanumeric() || c == ' ' || c == '_')
            && indent <= 12
        {
            push(spans, base, base + colon + 1, Tone::Key);
            highlight_status_value(
                &line[colon + 1..],
                base + colon + 1,
                base + line.len(),
                spans,
            );
            return;
        }
    }

    highlight_keywords(line, base, spans);
}

/// Length in bytes of a shell prompt (`user@host:path$ `) at the start of `line`.
fn shell_prompt_end(line: &str) -> Option<usize> {
    let marker = "$ ";

    // Take the earliest "$ " where the prefix looks like a shell prompt.
    for (idx, _) in line.match_indices(marker).take(1) {
        let prefix = &line[..idx + marker.len()];
        if prefix.contains('@') && prefix.contains(':') && !prefix.chars().any(|c| c == '\t') {
            return Some(prefix.len());
        }
    }
    None
}

fn highlight_command(rest: &str, base: usize, spans: &mut Vec<(usize, usize, Tone)>) {
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut token_index = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            push(spans, base + start, base + i, Tone::StringLit);
            token_index += 1;
            continue;
        }
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let token = &rest[start..i];
        let tone = if token_index == 0 {
            Some(Tone::Command)
        } else if token.starts_with('-') && token.len() > 1 {
            Some(Tone::Flag)
        } else if token.starts_with('/')
            || token.starts_with("./")
            || token.starts_with("~/")
            || token.starts_with("../")
            || (token.contains('/') && !token.contains("://"))
        {
            Some(Tone::Path)
        } else if token.parse::<u64>().is_ok() || token.parse::<f64>().is_ok() {
            Some(Tone::Number)
        } else {
            None
        };
        if let Some(tone) = tone {
            push(spans, base + start, base + i, tone);
        }
        token_index += 1;
    }
}

fn highlight_status_value(
    value: &str,
    base: usize,
    end: usize,
    spans: &mut Vec<(usize, usize, Tone)>,
) {
    let lower = value.to_ascii_lowercase();
    let tone = if lower.contains("active (running)") || lower.contains("enabled") {
        Some(Tone::Success)
    } else if lower.contains("failed") || lower.contains("inactive") || lower.contains("error") {
        Some(Tone::Error)
    } else {
        None
    };
    if let Some(tone) = tone {
        push(spans, base, end, tone);
    } else {
        let trimmed_start = value.len() - value.trim_start().len();
        push(spans, base + trimmed_start, end, Tone::Dim);
    }
}

fn highlight_keywords(line: &str, base: usize, spans: &mut Vec<(usize, usize, Tone)>) {
    let lower = line.to_lowercase();
    let mut applied_error = false;
    let error_words = [
        "error",
        "failed",
        "failure",
        "denied",
        "not found",
        "ошибка",
        "не удалось",
        "отказано",
    ];
    for word in error_words {
        if let Some(pos) = lower.find(word) {
            let start = base + floor_char(line, pos);
            let end = base + ceil_char(line, pos + word.len());
            push(spans, start, end, Tone::Error);
            applied_error = true;
        }
    }
    if !applied_error {
        let success_words = [
            "готово",
            "установлена",
            "установлено",
            "success",
            "done",
            "started",
            "running",
            "active",
        ];
        for word in success_words {
            if let Some(pos) = lower.find(word) {
                let start = base + floor_char(line, pos);
                let end = base + ceil_char(line, pos + word.len());
                push(spans, start, end, Tone::Success);
                break;
            }
        }
    }
    let warn_words = ["warning", "предупреждение", "[sudo]", "внимание"];
    for word in warn_words {
        if let Some(pos) = lower.find(word) {
            let start = base + floor_char(line, pos);
            let end = base + ceil_char(line, pos + word.len());
            push(spans, start, end, Tone::Warn);
        }
    }
}

fn floor_char(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tones(text: &str, needle: &str) -> Vec<Tone> {
        let start = text.find(needle).expect("needle present");
        let end = start + needle.len();
        highlight_terminal(text)
            .into_iter()
            .filter(|(s, e, _)| *s < end && *e > start)
            .map(|(_, _, tone)| tone)
            .collect()
    }

    #[test]
    fn strips_csi_colors_and_osc_titles() {
        let raw = b"\x1b]0;title\x07\x1b[1;32mhello\x1b[0m \x1b[38;5;208mworld\x1b[0m\n";
        assert_eq!(sanitize_terminal(raw, 1000), "hello world\n");
    }

    #[test]
    fn applies_carriage_return_overwrite() {
        let raw = b"progress 10%\rprogress 100%\ndone\n";
        assert_eq!(sanitize_terminal(raw, 1000), "progress 100%\ndone\n");
    }

    #[test]
    fn applies_backspace_and_drops_control_chars() {
        let raw = b"abc\x08d\x07 ok\r\n";
        assert_eq!(sanitize_terminal(raw, 1000), "abd ok\n");
    }

    #[test]
    fn keeps_utf8_and_tail_limit() {
        let raw = "строка 1\nстрока 2\nстрока 3\n".as_bytes();
        let out = sanitize_terminal(raw, 18);
        assert!(out.contains("строка 3"), "out={out:?}");
        assert!(!out.starts_with("строка 1"));
        assert!(out.chars().count() <= 18);
    }

    #[test]
    fn highlights_prompt_command_flags_paths_and_numbers() {
        let text = "admin@demo-host:~$ systemctl --user restart /tmp/app 42\n";
        assert_eq!(tones(text, "admin@demo-host:~$ "), vec![Tone::Prompt]);
        assert_eq!(tones(text, "systemctl"), vec![Tone::Command]);
        assert_eq!(tones(text, "--user"), vec![Tone::Flag]);
        assert_eq!(tones(text, "/tmp/app"), vec![Tone::Path]);
        assert_eq!(tones(text, "42"), vec![Tone::Number]);
        let spans = highlight_terminal(text);
        for (s, e, _) in &spans {
            assert!(text.is_char_boundary(*s) && text.is_char_boundary(*e));
            assert!(s < e && *e <= text.len());
        }
        for pair in spans.windows(2) {
            assert!(pair[0].1 <= pair[1].0, "spans overlap: {:?}", pair);
        }
    }

    #[test]
    fn highlights_systemd_status_errors_success_and_warnings() {
        let text = "● demo-web.service - Demo web server\n     Active: active (running) since now\n     Loaded: loaded (/tmp/demo-web.service; enabled)\n     Memory: 412.4M\n[sudo] пароль для admin:\nОшибка: connection failed\nГотово\n";
        assert_eq!(
            tones(text, "● demo-web.service"),
            vec![Tone::Command, Tone::Command]
        );
        assert_eq!(tones(text, "Active:"), vec![Tone::Key]);
        assert!(tones(text, "active (running)").contains(&Tone::Success));
        assert_eq!(tones(text, "Memory:"), vec![Tone::Key]);
        assert_eq!(tones(text, "[sudo]"), vec![Tone::Warn]);
        assert!(tones(text, "Ошибка").contains(&Tone::Error));
        assert!(tones(text, "Готово").contains(&Tone::Success));
        let spans = highlight_terminal(text);
        for pair in spans.windows(2) {
            assert!(pair[0].1 <= pair[1].0, "spans overlap: {:?}", pair);
        }
    }

    #[test]
    fn handles_utf8_boundaries_and_comments() {
        let text = "# комментарий\nадмин@сервер:~$ echo «привет» 7\n";
        let spans = highlight_terminal(text);
        for (s, e, _) in &spans {
            assert!(
                text.is_char_boundary(*s) && text.is_char_boundary(*e),
                "bad span {s}..{e}"
            );
        }
        assert_eq!(tones(text, "# комментарий"), vec![Tone::Dim]);
    }
}
