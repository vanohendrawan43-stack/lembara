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

    loop {
        tokio::select! {
            Some(chunk) = rx.recv() => {
                let text = String::from_utf8_lossy(&chunk).to_string();
                if socket.send(Message::Text(text.into())).await.is_err() {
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

    let _ = tokio::task::spawn_blocking(move || {
        let _ = child.kill();
        let _ = child.wait();
    })
    .await;
}
