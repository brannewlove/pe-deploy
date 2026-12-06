use anyhow::Result;
use pe_common::protocol::{ControlMsg, TunnelFrame};
use pe_common::tunnel::TunnelSender;
use std::process::Stdio;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

pub struct RemoteShell {
    stdin_tx: mpsc::Sender<String>,
    kill_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl RemoteShell {
    pub fn spawn(tunnel_tx: TunnelSender) -> Result<Self> {
        #[cfg(windows)]
        let mut child: Child = Command::new("cmd.exe")
            .args(["/Q", "/K", "chcp 65001 >nul"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        #[cfg(not(windows))]
        let mut child: Child = Command::new("sh")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let mut stdin = child.stdin.take().expect("piped stdin");
        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut stderr = child.stderr.take().expect("piped stderr");

        let (stdin_tx, mut stdin_rx) = mpsc::channel::<String>(64);
        let (kill_tx, mut kill_rx) = tokio::sync::oneshot::channel::<()>();

        // Writer task
        tokio::spawn(async move {
            while let Some(line) = stdin_rx.recv().await {
                if stdin.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                let _ = stdin.flush().await;
            }
        });

        // Stdout reader
        let tx_out = tunnel_tx.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match stdout.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let text = String::from_utf8_lossy(&buf[..n]).to_string();
                        if let Ok(frame) = TunnelFrame::control(&ControlMsg::ShellOutput { data: text }) {
                            if tx_out.send_frame(&frame).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        // Stderr reader
        let tx_err = tunnel_tx.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match stderr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let text = String::from_utf8_lossy(&buf[..n]).to_string();
                        if let Ok(frame) = TunnelFrame::control(&ControlMsg::ShellOutput { data: text }) {
                            if tx_err.send_frame(&frame).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        // Lifecycle supervisor
        tokio::spawn(async move {
            tokio::select! {
                _ = child.wait() => {}
                _ = &mut kill_rx => {
                    let _ = child.kill().await;
                }
            }
        });

        Ok(Self {
            stdin_tx,
            kill_tx: Some(kill_tx),
        })
    }

    pub async fn write_input(&self, data: String) {
        let _ = self.stdin_tx.send(data).await;
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.kill_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for RemoteShell {
    fn drop(&mut self) {
        self.stop();
    }
}
