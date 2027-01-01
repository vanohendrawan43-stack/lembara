use axum::extract::ws::{Message, WebSocket};
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use serde::Deserialize;
use std::io::{Read, Write};
use tokio::sync::mpsc;

#[derive(Deserialize)]
struct ControlMsg {
    #[serde(rename = "type")]
    kind: String,
    cols: Option<u16>,
    rows: Option<u16>,
}

pub async fn handle_terminal_ws(mut socket: WebSocket) {
    let pty_system = native_pty_system();
    let pair = match pty_system.openpty(PtySize {
        rows: 26,
        cols: 96,
        pixel_width: 0,
        pixel_height: 0,
    }) {
        Ok(p) => p,
        Err(e) => {
            let _ = socket
                .send(Message::Text(format!("Gagal membuka PTY: {}\r\n", e).into()))
                .await;
            return;
        }
    };

    #[cfg(target_os = "linux")]
    let cmd = {
        let shell = if std::path::Path::new("/bin/bash").exists() {
            "/bin/bash"
        } else {
            "/bin/sh"
        };
        let mut c = CommandBuilder::new(shell);
        c.env("TERM", "xterm-256color");
        c
    };

    #[cfg(not(target_os = "linux"))]
    let cmd = CommandBuilder::new("powershell.exe");

    let mut child = match pair.slave.spawn_command(cmd) {
        Ok(c) => c,
        Err(e) => {
            let _ = socket
                .send(Message::Text(format!("Gagal menjalankan shell: {}\r\n", e).into()))
                .await;
            return;
        }
    };
    drop(pair.slave);

    let mut reader = match pair.master.try_clone_reader() {
        Ok(r) => r,
        Err(e) => {
            let _ = socket
                .send(Message::Text(format!("Gagal membaca PTY: {}\r\n", e).into()))
                .await;
            let _ = child.kill();
            return;
        }
    };

    let mut writer = match pair.master.take_writer() {
        Ok(w) => w,
        Err(e) => {
            let _ = socket
                .send(Message::Text(format!("Gagal menulis PTY: {}\r\n", e).into()))
                .await;
            let _ = child.kill();
            return;
        }
    };

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);

    // Blocking reader thread -> async channel
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let master = pair.master;
    let mut utf8_pending: Vec<u8> = Vec::new();

    loop {
        tokio::select! {
            Some(chunk) = rx.recv() => {
                let text = decode_utf8_stream_chunk(&mut utf8_pending, &chunk);
                if !text.is_empty() && socket.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
            ws_msg = socket.recv() => {
                match ws_msg {
                    Some(Ok(Message::Text(txt))) => {
                        if txt.starts_with('{') {
                            if let Ok(ctrl) = serde_json::from_str::<ControlMsg>(&txt) {
                                if ctrl.kind == "resize" {
                                    if let (Some(cols), Some(rows)) = (ctrl.cols, ctrl.rows) {
                                        let _ = master.resize(PtySize {
                                            rows: rows.clamp(5, 200),
                                            cols: cols.clamp(20, 400),
                                            pixel_width: 0,
                                            pixel_height: 0,
                                        });
                                    }
                                    continue;
                                }
                            }
                        }
                        if writer.write_all(txt.as_bytes()).is_err() {
                            break;
                        }
                        let _ = writer.flush();
                    }
                    Some(Ok(Message::Binary(bin))) => {
                        if writer.write_all(&bin).is_err() {
                            break;
                        }
                        let _ = writer.flush();
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }

    drop(writer);
    drop(master);
    let _ = tokio::task::spawn_blocking(move || {
        let _ = child.kill();
        let _ = child.wait();
    })
    .await;
}

/// Decodes a PTY byte chunk while preserving incomplete trailing multi-byte UTF-8 sequences
/// across buffer boundaries so box-drawing chars (`htop`/`tmux`) never corrupt (BUG-11).
pub fn decode_utf8_stream_chunk(pending: &mut Vec<u8>, chunk: &[u8]) -> String {
    pending.extend_from_slice(chunk);
    let mut out = String::new();
    let mut idx = 0usize;

    while idx < pending.len() {
        match std::str::from_utf8(&pending[idx..]) {
            Ok(valid) => {
                out.push_str(valid);
                idx = pending.len();
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    out.push_str(&String::from_utf8_lossy(&pending[idx..idx + valid_len]));
                    idx += valid_len;
                }
                match err.error_len() {
                    Some(bad_len) => {
                        out.push('\u{FFFD}');
                        idx += bad_len;
                    }
                    None => {
                        break;
                    }
                }
            }
        }
    }

    if idx >= pending.len() {
        pending.clear();
    } else if idx > 0 {
        pending.drain(..idx);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_utf8_stream_chunk_splits_multibyte_cleanly() {
        // Box-drawing char '─' is 3 bytes: [0xE2, 0x94, 0x80]
        let mut pending = Vec::new();
        let part1 = [b'A', 0xE2, 0x94];
        let part2 = [0x80, b'B'];
        let s1 = decode_utf8_stream_chunk(&mut pending, &part1);
        assert_eq!(s1, "A");
        assert_eq!(pending, vec![0xE2, 0x94]);
        let s2 = decode_utf8_stream_chunk(&mut pending, &part2);
        assert_eq!(s2, "─B");
        assert!(pending.is_empty());
    }
}
