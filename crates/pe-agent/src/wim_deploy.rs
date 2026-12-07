use crate::sysinfo::{find_dism_path, find_wimlib_path};
use anyhow::{anyhow, Context, Result};
use pe_common::protocol::{
    ControlMsg, DeployConfig, DeployMode, DeployProgress, FrameKind, PartitionMode, TunnelFrame,
};
use pe_common::tunnel::TunnelSender;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Instant;
use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::mpsc;

pub enum DeployStreamMsg {
    Chunk(Vec<u8>),
    Eof { total_bytes: u64, expected_sha256: [u8; 32] },
    Cancel,
}

pub struct ActiveDeployHandle {
    pub job_id: String,
    pub tx: mpsc::Sender<DeployStreamMsg>,
}

/// Launches the async WIM streaming deployment pipeline for a single job.
pub fn start_deploy_task(
    config: DeployConfig,
    tunnel_tx: TunnelSender,
    status_notify: mpsc::UnboundedSender<Option<DeployProgress>>,
) -> ActiveDeployHandle {
    let job_id = config.job_id.clone();
    let (tx, rx) = mpsc::channel::<DeployStreamMsg>(32);

    tokio::spawn(async move {
        let res = run_deploy_pipeline(config.clone(), tunnel_tx.clone(), rx, status_notify.clone()).await;
        match res {
            Ok((sha_hex, msg)) => {
                let done_prog = DeployProgress {
                    job_id: config.job_id.clone(),
                    stage: "완료".to_string(),
                    percent: 100.0,
                    bytes_done: config.image_size,
                    bytes_total: config.image_size,
                    speed_mbps: 0.0,
                    transport: tunnel_tx.transport_label.clone(),
                    message: msg.clone(),
                    finished: true,
                    success: true,
                };
                let _ = status_notify.send(Some(done_prog.clone()));
                send_control(&tunnel_tx, &ControlMsg::DeployProgress { progress: done_prog }).await;
                send_control(
                    &tunnel_tx,
                    &ControlMsg::DeployComplete {
                        job_id: config.job_id.clone(),
                        success: true,
                        message: msg,
                        sha256: sha_hex,
                    },
                )
                .await;

                if config.auto_reboot && !config.dry_run {
                    send_log(&tunnel_tx, &config.job_id, "자동 재부팅을 3초 후 실행합니다...").await;
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                    trigger_reboot();
                }
            }
            Err(e) => {
                let err_msg = format!("{e:#}");
                let fail_prog = DeployProgress {
                    job_id: config.job_id.clone(),
                    stage: "실패".to_string(),
                    percent: 0.0,
                    bytes_done: 0,
                    bytes_total: config.image_size,
                    speed_mbps: 0.0,
                    transport: tunnel_tx.transport_label.clone(),
                    message: err_msg.clone(),
                    finished: true,
                    success: false,
                };
                let _ = status_notify.send(Some(fail_prog.clone()));
                send_control(&tunnel_tx, &ControlMsg::DeployProgress { progress: fail_prog }).await;
                send_control(
                    &tunnel_tx,
                    &ControlMsg::DeployComplete {
                        job_id: config.job_id.clone(),
                        success: false,
                        message: err_msg,
                        sha256: String::new(),
                    },
                )
                .await;
            }
        }
    });

    ActiveDeployHandle { job_id, tx }
}

async fn send_control(tunnel_tx: &TunnelSender, msg: &ControlMsg) {
    if let Ok(frame) = TunnelFrame::control(msg) {
        let _ = tunnel_tx.send_frame(&frame).await;
    }
}

async fn send_log(tunnel_tx: &TunnelSender, job_id: &str, line: impl Into<String>) {
    send_control(
        tunnel_tx,
        &ControlMsg::DeployLog {
            job_id: job_id.to_string(),
            line: line.into(),
        },
    )
    .await;
}

async fn send_progress(
    tunnel_tx: &TunnelSender,
    status_notify: &mpsc::UnboundedSender<Option<DeployProgress>>,
    p: DeployProgress,
) {
    let _ = status_notify.send(Some(p.clone()));
    send_control(tunnel_tx, &ControlMsg::DeployProgress { progress: p }).await;
}

fn clean_drive_letter(s: &str, default_letter: char) -> char {
    s.chars()
        .find(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or(default_letter)
}

enum StreamSink {
    DryRun,
    WimlibPipe {
        child: Child,
        stdin: Option<ChildStdin>,
        finished_ok: bool,
    },
    TempFileForDism {
        file: File,
        path: PathBuf,
    },
    DirectFile {
        file: File,
        path: PathBuf,
    },
}

async fn cleanup_sink_on_abort(sink: StreamSink) {
    match sink {
        StreamSink::DryRun => {}
        StreamSink::WimlibPipe { mut child, stdin, finished_ok } => {
            drop(stdin);
            if !finished_ok {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }
        StreamSink::TempFileForDism { file, path }
        | StreamSink::DirectFile { file, path } => {
            drop(file);
            let _ = tokio::fs::remove_file(&path).await;
        }
    }
}

async fn run_deploy_pipeline(
    cfg: DeployConfig,
    tunnel_tx: TunnelSender,
    mut rx: mpsc::Receiver<DeployStreamMsg>,
    status_notify: mpsc::UnboundedSender<Option<DeployProgress>>,
) -> Result<(String, String)> {
    let target_letter = clean_drive_letter(&cfg.target_drive, 'W');
    let efi_letter = clean_drive_letter(&cfg.efi_drive, 'S');
    let target_root = format!("{}:\\", target_letter);

    send_log(
        &tunnel_tx,
        &cfg.job_id,
        format!(
            "더빙 작업 시작: {} (모드: {:?}, 디스크: {}, 파티션: {:?}, 전송: {}, DryRun: {})",
            cfg.image_name, cfg.mode, cfg.disk_index, cfg.partition_mode, tunnel_tx.transport_label, cfg.dry_run
        ),
    )
    .await;

    // -----------------------------------------------------------------------
    // Step 1: Optional Disk Partitioning via diskpart
    // -----------------------------------------------------------------------
    if cfg.mode != DeployMode::FileOnly && cfg.partition_mode != PartitionMode::KeepExisting {
        send_progress(
            &tunnel_tx,
            &status_notify,
            DeployProgress {
                job_id: cfg.job_id.clone(),
                stage: "파티셔닝".to_string(),
                percent: 2.0,
                bytes_done: 0,
                bytes_total: cfg.image_size,
                speed_mbps: 0.0,
                transport: tunnel_tx.transport_label.clone(),
                message: format!("Disk {} 초기화 및 파티션 생성 중...", cfg.disk_index),
                finished: false,
                success: false,
            },
        )
        .await;

        if cfg.dry_run {
            send_log(
                &tunnel_tx,
                &cfg.job_id,
                format!(
                    "[DRY-RUN] diskpart 파티셔닝 시뮬레이션 (Disk {}, {:?}, {}:/{}:)",
                    cfg.disk_index, cfg.partition_mode, efi_letter, target_letter
                ),
            )
            .await;
        } else {
            run_diskpart(
                cfg.disk_index,
                cfg.partition_mode,
                efi_letter,
                target_letter,
                &tunnel_tx,
                &cfg.job_id,
            )
            .await?;
        }
    }

    // -----------------------------------------------------------------------
    // Step 1.5: Optional Quick Format of target OS volume (avoids WindowsApps ACL error)
    // -----------------------------------------------------------------------
    if cfg.mode != DeployMode::FileOnly && !cfg.dry_run {
        if cfg.format_target {
            send_progress(
                &tunnel_tx,
                &status_notify,
                DeployProgress {
                    job_id: cfg.job_id.clone(),
                    stage: "대상 볼륨 포맷".to_string(),
                    percent: 3.0,
                    bytes_done: 0,
                    bytes_total: cfg.image_size,
                    speed_mbps: 0.0,
                    transport: tunnel_tx.transport_label.clone(),
                    message: format!("대상 OS 드라이브 ({}:) 빠른 포맷(NTFS) 중...", target_letter),
                    finished: false,
                    success: false,
                },
            )
            .await;
            run_quick_format(target_letter, &cfg.format_label, &tunnel_tx, &cfg.job_id).await?;
        } else {
            let winapps = PathBuf::from(format!("{}\\Program Files\\WindowsApps", target_root.trim_end_matches('\\')));
            if winapps.exists() {
                send_log(
                    &tunnel_tx,
                    &cfg.job_id,
                    format!(
                        "[주의] {} 에 기존 WindowsApps 폴더가 남아 있습니다. wimlib 권한 오류(코드 37)가 발생할 수 있으므로 '대상 OS 드라이브 빠른 포맷'을 체크하거나 원격에서 {} 드라이브를 포맷 후 진행하세요.",
                        winapps.display(),
                        target_letter
                    ),
                )
                .await;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Step 2: Prepare Streaming Sink (Zero-Disk Pipe vs Target SSD Temp vs File)
    // -----------------------------------------------------------------------
    let mut sink = if cfg.dry_run {
        send_log(
            &tunnel_tx,
            &cfg.job_id,
            "[DRY-RUN] 실제 디스크 쓰기 없이 네트워크 스트리밍 + SHA-256 무결성 검증만 수행합니다.",
        )
        .await;
        StreamSink::DryRun
    } else {
        match cfg.mode {
            DeployMode::PipableWim => {
                let wimlib = find_wimlib_path().ok_or_else(|| {
                    anyhow!(
                        "WinPE에 wimlib-imagex.exe가 없습니다. pe-agent.exe와 같은 폴더에 wimlib-imagex.exe + libwim-15.dll을 배치하거나 DISM 호환 모드를 선택하세요."
                    )
                })?;
                send_log(
                    &tunnel_tx,
                    &cfg.job_id,
                    format!(
                        "Pipable WIM 제로디스크 스트리밍 시작: {} apply - {} {}",
                        wimlib.display(),
                        cfg.wim_index,
                        target_root
                    ),
                )
                .await;
                let mut child = Command::new(&wimlib)
                    .args(["apply", "-", &cfg.wim_index.to_string(), &target_root])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .with_context(|| format!("wimlib-imagex 실행 실패: {}", wimlib.display()))?;

                let stdin = child.stdin.take().expect("wimlib stdin");
                spawn_process_log_forwarder(
                    child.stdout.take(),
                    child.stderr.take(),
                    tunnel_tx.clone(),
                    cfg.job_id.clone(),
                );
                StreamSink::WimlibPipe {
                    child,
                    stdin: Some(stdin),
                    finished_ok: false,
                }
            }
            DeployMode::StandardDism => {
                let _ = find_dism_path()
                    .ok_or_else(|| anyhow!("WinPE에서 dism.exe를 찾을 수 없습니다."))?;
                let tmp_path = PathBuf::from(format!("{}_pe_deploy_tmp.wim", target_root));
                send_log(
                    &tunnel_tx,
                    &cfg.job_id,
                    format!(
                        "표준 WIM(DISM 호환) 모드: 대상 SSD 임시 파일({})로 스트리밍 수신 후 DISM 적용합니다.",
                        tmp_path.display()
                    ),
                )
                .await;
                let file = File::create(&tmp_path)
                    .await
                    .with_context(|| format!("임시 WIM 파일 생성 실패: {}", tmp_path.display()))?;
                StreamSink::TempFileForDism {
                    file,
                    path: tmp_path,
                }
            }
            DeployMode::FileOnly => {
                let dest = cfg
                    .dest_file_path
                    .clone()
                    .unwrap_or_else(|| format!("X:\\{}", cfg.image_name));
                let dest_path = PathBuf::from(&dest);
                if let Some(parent) = dest_path.parent() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
                let file = File::create(&dest_path)
                    .await
                    .with_context(|| format!("대상 파일 생성 실패: {}", dest_path.display()))?;
                send_log(
                    &tunnel_tx,
                    &cfg.job_id,
                    format!("파일 스트리밍 수신 준비 완료: {}", dest_path.display()),
                )
                .await;
                StreamSink::DirectFile {
                    file,
                    path: dest_path,
                }
            }
        }
    };

    // Signal Master that sink is ready to receive chunks!
    send_control(
        &tunnel_tx,
        &ControlMsg::DeployReady {
            job_id: cfg.job_id.clone(),
        },
    )
    .await;

    // -----------------------------------------------------------------------
    // Step 3: Receive Stream Chunks + Real-time SHA-256 + Flow Control ACK
    // -----------------------------------------------------------------------
    let mut hasher = Sha256::new();
    let mut bytes_received: u64 = 0;
    let mut last_ack_bytes: u64 = 0;
    let start_time = Instant::now();
    let mut last_progress_time = Instant::now();
    let expected_eof: (u64, [u8; 32]);

    loop {
        match rx.recv().await {
            Some(DeployStreamMsg::Chunk(chunk)) => {
                if chunk.len() < 12 {
                    continue;
                }
                let data = &chunk[12..]; // [u64 offset][u32 seq][data...]
                hasher.update(data);

                match &mut sink {
                    StreamSink::DryRun => {}
                    StreamSink::WimlibPipe {
                        child,
                        stdin,
                        finished_ok,
                    } => {
                        if let Some(s) = stdin.as_mut() {
                            if let Err(write_err) = s.write_all(data).await {
                                // wimlib-imagex may finish applying ("Done applying WIM image.")
                                // and exit 0 before reading trailing XML/metadata bytes from stdin.
                                *stdin = None;
                                match tokio::time::timeout(
                                    std::time::Duration::from_secs(5),
                                    child.wait(),
                                )
                                .await
                                {
                                    Ok(Ok(status)) if status.success() => {
                                        *finished_ok = true;
                                        send_log(
                                            &tunnel_tx,
                                            &cfg.job_id,
                                            "wimlib-imagex 이미지 적용 정상 완료 (종료 코드 0) — 남은 스트림 트레일러 무결성 검증 중...",
                                        )
                                        .await;
                                    }
                                    Ok(Ok(status)) => {
                                        anyhow::bail!(
                                            "wimlib-imagex 오류 종료 (코드: {:?}): {}",
                                            status.code(),
                                            write_err
                                        );
                                    }
                                    _ => {
                                        let _ = child.kill().await;
                                        anyhow::bail!(
                                            "wimlib-imagex stdin 파이프 쓰기 실패 (표준 WIM을 Pipable 모드로 보냈는지 확인하세요): {}",
                                            write_err
                                        );
                                    }
                                }
                            }
                        }
                    }
                    StreamSink::TempFileForDism { file, .. }
                    | StreamSink::DirectFile { file, .. } => {
                        file.write_all(data).await.context("대상 파일 쓰기 실패")?;
                    }
                }

                bytes_received += data.len() as u64;

                // Send flow-control FileAck every 2 MB
                if bytes_received - last_ack_bytes >= 2 * 1024 * 1024 {
                    last_ack_bytes = bytes_received;
                    let ack_frame = TunnelFrame {
                        kind: FrameKind::FileAck,
                        payload: bytes_received.to_be_bytes().to_vec(),
                    };
                    let _ = tunnel_tx.send_frame(&ack_frame).await;
                }

                // Emit progress every 400ms
                if last_progress_time.elapsed().as_millis() >= 400 {
                    last_progress_time = Instant::now();
                    let elapsed = start_time.elapsed().as_secs_f32().max(0.001);
                    let speed_mbps = (bytes_received as f32 / (1024.0 * 1024.0)) / elapsed;
                    let raw_pct = if cfg.image_size > 0 {
                        (bytes_received as f32 / cfg.image_size as f32) * 100.0
                    } else {
                        0.0
                    };
                    // In DISM mode, streaming is 0..60%, DISM apply is 60..95%
                    let ui_pct = if cfg.mode == DeployMode::StandardDism && !cfg.dry_run {
                        (raw_pct * 0.6).min(60.0)
                    } else {
                        raw_pct.min(98.0)
                    };
                    let stage = match cfg.mode {
                        DeployMode::PipableWim => "스트리밍 더빙 (wimlib)",
                        DeployMode::StandardDism => "WIM 스트리밍 수신",
                        DeployMode::FileOnly => "파일 전송",
                    };
                    send_progress(
                        &tunnel_tx,
                        &status_notify,
                        DeployProgress {
                            job_id: cfg.job_id.clone(),
                            stage: stage.to_string(),
                            percent: ui_pct,
                            bytes_done: bytes_received,
                            bytes_total: cfg.image_size,
                            speed_mbps,
                            transport: tunnel_tx.transport_label.clone(),
                            message: format!(
                                "{:.1} MB / {:.1} MB ({:.1} MB/s)",
                                bytes_received as f64 / (1024.0 * 1024.0),
                                cfg.image_size as f64 / (1024.0 * 1024.0),
                                speed_mbps
                            ),
                            finished: false,
                            success: false,
                        },
                    )
                    .await;
                }
            }
            Some(DeployStreamMsg::Eof {
                total_bytes,
                expected_sha256,
            }) => {
                expected_eof = (total_bytes, expected_sha256);
                break;
            }
            Some(DeployStreamMsg::Cancel) => {
                cleanup_sink_on_abort(sink).await;
                anyhow::bail!("사용자가 더빙 작업을 취소했습니다.");
            }
            None => {
                cleanup_sink_on_abort(sink).await;
                anyhow::bail!("스트림 연결이 예기치 않게 종료되었습니다.");
            }
        }
    }

    // Final ACK
    let _ = tunnel_tx
        .send_frame(&TunnelFrame {
            kind: FrameKind::FileAck,
            payload: bytes_received.to_be_bytes().to_vec(),
        })
        .await;

    // Verify byte count & SHA-256 integrity
    let actual_sha = hasher.finalize();
    let sha_hex = hex::encode(actual_sha);

    if bytes_received != expected_eof.0 {
        cleanup_sink_on_abort(sink).await;
        anyhow::bail!(
            "수신 바이트 불일치: 예상 {} bytes, 실제 {} bytes",
            expected_eof.0,
            bytes_received
        );
    }
    if actual_sha.as_slice() != expected_eof.1.as_slice() {
        cleanup_sink_on_abort(sink).await;
        anyhow::bail!(
            "SHA-256 무결성 검증 실패! 예상 {}, 실제 {}",
            hex::encode(expected_eof.1),
            sha_hex
        );
    }

    let elapsed = start_time.elapsed().as_secs_f32().max(0.001);
    let avg_mbps = (bytes_received as f32 / (1024.0 * 1024.0)) / elapsed;
    send_log(
        &tunnel_tx,
        &cfg.job_id,
        format!(
            "스트림 무결성 검증 성공 (SHA-256: {}..., 평균 {:.1} MB/s)",
            &sha_hex[..16],
            avg_mbps
        ),
    )
    .await;

    // -----------------------------------------------------------------------
    // Step 4: Finalize Sink (Wait wimlib or run DISM + delete temp WIM)
    // -----------------------------------------------------------------------
    match sink {
        StreamSink::DryRun => {
            return Ok((
                sha_hex,
                format!(
                    "[DRY-RUN 완료] {:.1} MB 스트리밍 & SHA-256 검증 통과 (평균 {:.1} MB/s)",
                    bytes_received as f64 / (1024.0 * 1024.0),
                    avg_mbps
                ),
            ));
        }
        StreamSink::WimlibPipe {
            mut child,
            stdin,
            finished_ok,
        } => {
            if !finished_ok {
                if let Some(mut s) = stdin {
                    let _ = s.flush().await;
                    drop(s); // Signal EOF to wimlib-imagex
                }
                let status = child.wait().await?;
                if !status.success() {
                    anyhow::bail!("wimlib-imagex가 오류 코드로 종료되었습니다: {:?}", status.code());
                }
            }
            send_log(&tunnel_tx, &cfg.job_id, "wimlib-imagex 이미지 적용 완료!").await;
        }
        StreamSink::TempFileForDism { mut file, path } => {
            file.flush().await?;
            drop(file);

            send_progress(
                &tunnel_tx,
                &status_notify,
                DeployProgress {
                    job_id: cfg.job_id.clone(),
                    stage: "DISM 적용 중".to_string(),
                    percent: 65.0,
                    bytes_done: bytes_received,
                    bytes_total: cfg.image_size,
                    speed_mbps: avg_mbps,
                    transport: tunnel_tx.transport_label.clone(),
                    message: "WinPE 내장 DISM으로 이미지 전개 중...".to_string(),
                    finished: false,
                    success: false,
                },
            )
            .await;

            let dism_res = run_dism_apply(&path, cfg.wim_index, &target_root, &tunnel_tx, &cfg.job_id).await;
            // Always clean up temp WIM file
            let _ = tokio::fs::remove_file(&path).await;
            send_log(&tunnel_tx, &cfg.job_id, "임시 WIM 파일 정리 완료.").await;
            dism_res?;
        }
        StreamSink::DirectFile { mut file, path } => {
            file.flush().await?;
            drop(file);
            return Ok((
                sha_hex,
                format!("파일 저장 완료: {} ({:.1} MB/s)", path.display(), avg_mbps),
            ));
        }
    }

    // -----------------------------------------------------------------------
    // Step 5: Optional Bootloader Setup (bcdboot — supports unmounted/empty EFI drive)
    // -----------------------------------------------------------------------
    if cfg.setup_bootloader && cfg.mode != DeployMode::FileOnly {
        send_progress(
            &tunnel_tx,
            &status_notify,
            DeployProgress {
                job_id: cfg.job_id.clone(),
                stage: "부트로더 구성".to_string(),
                percent: 96.0,
                bytes_done: bytes_received,
                bytes_total: cfg.image_size,
                speed_mbps: avg_mbps,
                transport: tunnel_tx.transport_label.clone(),
                message: "bcdboot 부트로더 기록 중...".to_string(),
                finished: false,
                success: false,
            },
        )
        .await;

        setup_bootloader_smart(
            target_letter,
            &cfg.efi_drive,
            cfg.partition_mode,
            &tunnel_tx,
            &cfg.job_id,
        )
        .await?;
    }

    Ok((
        sha_hex,
        format!("WIM 이미지 더빙 완료 (평균 {:.1} MB/s)", avg_mbps),
    ))
}

async fn run_quick_format(
    target_letter: char,
    format_label: &str,
    tunnel_tx: &TunnelSender,
    job_id: &str,
) -> Result<()> {
    let drive = format!("{}:", target_letter);
    let clean_label: String = format_label
        .trim()
        .chars()
        .filter(|c| !matches!(c, '"' | '/' | '\\' | ':' | '*' | '?' | '<' | '>' | '|'))
        .take(32)
        .collect();

    let mut args = vec![
        drive.clone(),
        "/FS:NTFS".to_string(),
        "/Q".to_string(),
        "/Y".to_string(),
    ];
    if !clean_label.is_empty() {
        args.push(format!("/V:{}", clean_label));
    }

    send_log(
        tunnel_tx,
        job_id,
        format!(
            "실행: format.com {} (기존 파티션 유지, 볼륨만 빠른 포맷)",
            args.join(" ")
        ),
    )
    .await;

    let out = Command::new("format.com")
        .args(&args)
        .output()
        .await
        .context("format.com 실행 실패")?;

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for line in combined.lines().filter(|l| !l.trim().is_empty()) {
        send_log(tunnel_tx, job_id, format!("[format] {line}")).await;
    }
    if !out.status.success() {
        anyhow::bail!(
            "대상 드라이브({}) 빠른 포맷 실패 (종료 코드: {:?})",
            drive,
            out.status.code()
        );
    }
    Ok(())
}

async fn run_bcdboot_cmd(
    args: &[&str],
    tunnel_tx: &TunnelSender,
    job_id: &str,
) -> Result<bool> {
    send_log(
        tunnel_tx,
        job_id,
        format!("실행: bcdboot.exe {}", args.join(" ")),
    )
    .await;

    let out = Command::new("bcdboot.exe")
        .args(args)
        .output()
        .await
        .context("bcdboot.exe 실행 실패")?;

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for line in combined.lines().filter(|l| !l.trim().is_empty()) {
        send_log(tunnel_tx, job_id, format!("[bcdboot] {line}")).await;
    }
    Ok(out.status.success())
}

fn find_free_drive_letter() -> Option<char> {
    for c in ['S', 'Z', 'Y', 'V', 'U', 'T', 'R', 'Q'] {
        if !PathBuf::from(format!("{}:\\", c)).exists() {
            return Some(c);
        }
    }
    None
}

async fn setup_bootloader_smart(
    target_letter: char,
    efi_drive_raw: &str,
    partition_mode: PartitionMode,
    tunnel_tx: &TunnelSender,
    job_id: &str,
) -> Result<()> {
    let win_dir = format!("{}:\\Windows", target_letter);
    let fw_flag = match partition_mode {
        PartitionMode::LegacyMbr => "BIOS",
        _ => "UEFI",
    };

    // 1. If user explicitly provided an EFI drive letter and it actually exists, use it directly
    let explicit_efi = efi_drive_raw
        .chars()
        .find(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_uppercase());

    if let Some(el) = explicit_efi {
        let efi_root = PathBuf::from(format!("{}:\\", el));
        if efi_root.exists() {
            let sys_drive = format!("{}:", el);
            if run_bcdboot_cmd(&[&win_dir, "/s", &sys_drive, "/f", fw_flag], tunnel_tx, job_id).await? {
                return Ok(());
            }
            send_log(
                tunnel_tx,
                job_id,
                format!("지정된 EFI 드라이브({}:) bcdboot 실패 -> 자동 탐지 모드로 재시도합니다.", el),
            )
            .await;
        } else {
            send_log(
                tunnel_tx,
                job_id,
                format!("지정된 EFI 드라이브({}:)가 마운트되어 있지 않음 -> EFI 자동 탐지 모드로 전환합니다.", el),
            )
            .await;
        }
    } else {
        send_log(
            tunnel_tx,
            job_id,
            "EFI 드라이브 문자 미지정 -> EFI 시스템 파티션 자동 탐지 모드로 부트로더를 구성합니다.",
        )
        .await;
    }

    // 2. Try bcdboot without /s (Windows automatically locates unmounted EFI System Partition)
    if run_bcdboot_cmd(&[&win_dir], tunnel_tx, job_id).await? {
        return Ok(());
    }

    // 3. Fallback: temporarily mount EFI System Partition via `mountvol <free>: /S`, run bcdboot, then unmount
    if let Some(tmp_letter) = find_free_drive_letter() {
        let tmp_drive = format!("{}:", tmp_letter);
        send_log(
            tunnel_tx,
            job_id,
            format!("EFI 파티션 임시 마운트 시도: mountvol.exe {} /S", tmp_drive),
        )
        .await;
        if let Ok(mv) = Command::new("mountvol.exe")
            .args([&tmp_drive, "/S"])
            .output()
            .await
        {
            if mv.status.success() {
                let bcd_ok = run_bcdboot_cmd(&[&win_dir, "/s", &tmp_drive, "/f", "UEFI"], tunnel_tx, job_id)
                    .await
                    .unwrap_or(false);
                let _ = Command::new("mountvol.exe")
                    .args([&tmp_drive, "/D"])
                    .output()
                    .await;
                send_log(
                    tunnel_tx,
                    job_id,
                    format!("임시 마운트된 EFI 드라이브({}) 언마운트 완료.", tmp_drive),
                )
                .await;
                if bcd_ok {
                    return Ok(());
                }
            }
        }
    }

    // 4. Final fallback (e.g., Legacy BIOS single-partition layout): write boot files to target OS drive
    let target_sys = format!("{}:", target_letter);
    send_log(
        tunnel_tx,
        job_id,
        format!("UEFI 자동 탐지 실패 -> 대상 드라이브({})에 /f ALL로 부트로더 기록 시도...", target_sys),
    )
    .await;
    if run_bcdboot_cmd(&[&win_dir, "/s", &target_sys, "/f", "ALL"], tunnel_tx, job_id).await? {
        return Ok(());
    }

    anyhow::bail!("bcdboot 부트로더 자동 구성에 실패했습니다. 원격 CMD에서 수동으로 bcdboot를 실행해 주세요.")
}

async fn run_diskpart(
    disk_index: u32,
    mode: PartitionMode,
    efi_letter: char,
    target_letter: char,
    tunnel_tx: &TunnelSender,
    job_id: &str,
) -> Result<()> {
    let script = match mode {
        PartitionMode::UefiGpt => format!(
            "select disk {disk_index}\r\n\
             clean\r\n\
             convert gpt\r\n\
             create partition efi size=260\r\n\
             format quick fs=fat32 label=\"SYSTEM\"\r\n\
             assign letter={efi_letter}\r\n\
             create partition msr size=16\r\n\
             create partition primary\r\n\
             format quick fs=ntfs label=\"Windows\"\r\n\
             assign letter={target_letter}\r\n\
             exit\r\n"
        ),
        PartitionMode::LegacyMbr => format!(
            "select disk {disk_index}\r\n\
             clean\r\n\
             convert mbr\r\n\
             create partition primary size=500\r\n\
             format quick fs=ntfs label=\"System\"\r\n\
             active\r\n\
             assign letter={efi_letter}\r\n\
             create partition primary\r\n\
             format quick fs=ntfs label=\"Windows\"\r\n\
             assign letter={target_letter}\r\n\
             exit\r\n"
        ),
        PartitionMode::KeepExisting => return Ok(()),
    };

    let tmp_script = std::env::temp_dir().join(format!("pe_diskpart_{}.txt", job_id));
    tokio::fs::write(&tmp_script, script.as_bytes()).await?;

    let out = Command::new("diskpart.exe")
        .args(["/s", &tmp_script.to_string_lossy()])
        .output()
        .await
        .context("diskpart.exe 실행 실패")?;
    let _ = tokio::fs::remove_file(&tmp_script).await;

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for line in combined.lines().filter(|l| !l.trim().is_empty()) {
        send_log(tunnel_tx, job_id, format!("[diskpart] {line}")).await;
    }
    if !out.status.success() {
        anyhow::bail!("diskpart 실패 (코드: {:?})", out.status.code());
    }
    Ok(())
}

async fn run_dism_apply(
    wim_path: &PathBuf,
    wim_index: u32,
    target_root: &str,
    tunnel_tx: &TunnelSender,
    job_id: &str,
) -> Result<()> {
    let mut child = Command::new("dism.exe")
        .args([
            "/Apply-Image",
            &format!("/ImageFile:{}", wim_path.display()),
            &format!("/Index:{}", wim_index),
            &format!("/ApplyDir:{}", target_root),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("dism.exe 실행 실패")?;

    spawn_process_log_forwarder(
        child.stdout.take(),
        child.stderr.take(),
        tunnel_tx.clone(),
        job_id.to_string(),
    );

    let status = child.wait().await?;
    if !status.success() {
        anyhow::bail!("DISM Apply-Image 실패 (코드: {:?})", status.code());
    }
    Ok(())
}

fn spawn_process_log_forwarder(
    stdout: Option<tokio::process::ChildStdout>,
    stderr: Option<tokio::process::ChildStderr>,
    tunnel_tx: TunnelSender,
    job_id: String,
) {
    if let Some(out) = stdout {
        let tx = tunnel_tx.clone();
        let jid = job_id.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(out).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                if !line.trim().is_empty() {
                    send_log(&tx, &jid, line).await;
                }
            }
        });
    }
    if let Some(err) = stderr {
        tokio::spawn(async move {
            let mut reader = BufReader::new(err).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                if !line.trim().is_empty() {
                    send_log(&tunnel_tx, &job_id, format!("[stderr] {line}")).await;
                }
            }
        });
    }
}

pub fn trigger_reboot() {
    #[cfg(windows)]
    {
        let ok = std::process::Command::new("wpeutil")
            .arg("reboot")
            .spawn()
            .is_ok();
        if !ok {
            let _ = std::process::Command::new("shutdown")
                .args(["/r", "/t", "2"])
                .spawn();
        }
    }
}
