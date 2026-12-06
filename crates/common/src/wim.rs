use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub const MAGIC_STANDARD_WIM: &[u8; 8] = b"MSWIM\0\0\0";
pub const MAGIC_PIPABLE_WIM: &[u8; 8] = b"WLPWM\0\0\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WimFormat {
    PipableWim,
    StandardWim,
    UnknownOrEncrypted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WimHeaderInfo {
    pub file_name: String,
    pub file_path: String,
    pub file_size: u64,
    pub format: WimFormat,
    pub magic_hex: String,
    pub is_drm_suspected: bool,
    pub message: String,
}

/// Inspects a WIM/ESD file's 8-byte header to determine if it is Pipable WIM,
/// Standard WIM, or potentially corrupted / DRM-encrypted.
pub fn inspect_wim_file(path: &Path) -> Result<WimHeaderInfo> {
    let meta = std::fs::metadata(path).with_context(|| format!("파일을 열 수 없습니다: {}", path.display()))?;
    let file_size = meta.len();
    let mut f = File::open(path).with_context(|| format!("파일 읽기 실패: {}", path.display()))?;

    let mut magic = [0u8; 8];
    let n = f.read(&mut magic)?;
    let magic_hex = hex::encode(&magic[..n]);

    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown.wim".to_string());

    let (format, is_drm_suspected, message) = if n == 8 && &magic == MAGIC_PIPABLE_WIM {
        (
            WimFormat::PipableWim,
            false,
            "Pipable WIM (WLPWM) 확인됨: WinPE에서 로컬 저장 없이 제로디스크 파이프 스트리밍(wimlib) 가능".to_string(),
        )
    } else if n == 8 && &magic == MAGIC_STANDARD_WIM {
        (
            WimFormat::StandardWim,
            false,
            "표준 WIM/ESD (MSWIM) 확인됨: WinPE 내장 DISM 호환 모드 또는 1클릭 Pipable 변환 후 제로디스크 스트리밍 가능".to_string(),
        )
    } else {
        (
            WimFormat::UnknownOrEncrypted,
            true,
            format!(
                "경고: 표준 WIM 헤더(MSWIM/WLPWM)가 아닙니다(헤더: 0x{}). 사내 DRM 암호화되었거나 WIM이 아닌 파일일 수 있습니다. DRM 암호화된 WIM은 WinPE에서 복원할 수 없으므로 사내 보안 정책에 따라 정상 복호화 후 사용하세요.",
                magic_hex
            ),
        )
    };

    Ok(WimHeaderInfo {
        file_name,
        file_path: path.to_string_lossy().to_string(),
        file_size,
        format,
        magic_hex,
        is_drm_suspected,
        message,
    })
}
