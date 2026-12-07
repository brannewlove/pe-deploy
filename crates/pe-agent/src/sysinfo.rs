use pe_common::protocol::{AgentInfo, DiskInfo, NatType};
use std::path::PathBuf;
use std::process::Command;

pub fn collect_agent_info(
    group: String,
    nat_type: NatType,
    public_addr: Option<String>,
) -> AgentInfo {
    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "WinPE-PC".to_string());

    let (mac, local_ips) = collect_network_identity();
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let ram_mb = query_ram_mb();
    let firmware = query_firmware_type();
    let disks = enumerate_disks();
    let wimlib_available = find_wimlib_path().is_some();
    let dism_available = find_dism_path().is_some();

    AgentInfo {
        hostname,
        mac,
        local_ips,
        cpu_cores,
        ram_mb,
        firmware,
        nat_type,
        public_addr,
        group,
        disks,
        wimlib_available,
        dism_available,
        status: "idle".to_string(),
        active_deploy: None,
    }
}

pub fn find_wimlib_path() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let local = dir.join("wimlib-imagex.exe");
            if local.exists() {
                return Some(local);
            }
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let cand = dir.join("wimlib-imagex.exe");
            if cand.exists() {
                return Some(cand);
            }
        }
    }
    None
}

pub fn find_dism_path() -> Option<PathBuf> {
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let p = PathBuf::from(sysroot).join("System32").join("dism.exe");
        if p.exists() {
            return Some(p);
        }
    }
    let fallback = PathBuf::from(r"X:\Windows\System32\dism.exe");
    if fallback.exists() {
        return Some(fallback);
    }
    None
}

fn collect_network_identity() -> (String, Vec<String>) {
    let mut mac = "00-00-00-00-00-00".to_string();
    let mut ips = Vec::new();

    #[cfg(windows)]
    {
        if let Ok(out) = Command::new("ipconfig").arg("/all").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let trimmed = line.trim();
                if mac == "00-00-00-00-00-00"
                    && (trimmed.contains("Physical Address") || trimmed.contains("물리적 주소"))
                {
                    if let Some((_, rhs)) = trimmed.split_once(':') {
                        let cand = rhs.trim();
                        if cand.len() == 17 && cand.contains('-') {
                            mac = cand.to_uppercase();
                        }
                    }
                }
                if trimmed.contains("IPv4") {
                    if let Some((_, rhs)) = trimmed.split_once(':') {
                        let ip = rhs
                            .trim()
                            .split('(')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        if !ip.is_empty()
                            && !ip.starts_with("127.")
                            && !ip.starts_with("169.254.")
                            && !ips.contains(&ip)
                        {
                            ips.push(ip);
                        }
                    }
                }
            }
        }
    }

    (mac, ips)
}

#[cfg(windows)]
fn query_ram_mb() -> u64 {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    unsafe {
        let mut status: MEMORYSTATUSEX = std::mem::zeroed();
        status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut status) != 0 {
            status.ullTotalPhys / (1024 * 1024)
        } else {
            0
        }
    }
}

#[cfg(not(windows))]
fn query_ram_mb() -> u64 {
    0
}

#[cfg(windows)]
fn query_firmware_type() -> String {
    use windows_sys::Win32::System::SystemInformation::{
        FirmwareTypeBios, FirmwareTypeUefi, GetFirmwareType,
    };
    unsafe {
        let mut fw_type = 0i32;
        if GetFirmwareType(&mut fw_type) != 0 {
            if fw_type == FirmwareTypeUefi {
                return "UEFI".to_string();
            } else if fw_type == FirmwareTypeBios {
                return "BIOS".to_string();
            }
        }
    }
    "Unknown".to_string()
}

#[cfg(not(windows))]
fn query_firmware_type() -> String {
    "Unknown".to_string()
}

#[cfg(windows)]
pub fn enumerate_disks() -> Vec<DiskInfo> {
    let mut disks = enumerate_disks_win32();
    if disks.is_empty() {
        // Fallback when running without Administrator privileges (e.g. local test)
        disks = enumerate_disks_wmic_fallback();
    }
    disks
}

#[cfg(not(windows))]
pub fn enumerate_disks() -> Vec<DiskInfo> {
    Vec::new()
}

#[cfg(windows)]
fn enumerate_disks_win32() -> Vec<DiskInfo> {
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetLogicalDrives, GetVolumeInformationW, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        DISK_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
        IOCTL_STORAGE_QUERY_PROPERTY, PARTITION_STYLE_GPT, PARTITION_STYLE_MBR,
        STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, VOLUME_DISK_EXTENTS,
    };
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    // Map physical disk index -> mounted drive letters (e.g. "C:", "W:")
    let mut disk_volumes: HashMap<u32, Vec<String>> = HashMap::new();
    unsafe {
        let mask = GetLogicalDrives();
        for bit in 0..26u32 {
            if (mask & (1 << bit)) == 0 {
                continue;
            }
            let letter = (b'A' + bit as u8) as char;
            let vol_path = format!(r"\\.\{}:", letter);
            let wide = to_wide(&vol_path);
            let h = CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if h != INVALID_HANDLE_VALUE {
                let mut ext_buf = [0u8; 512];
                let mut ret = 0u32;
                if DeviceIoControl(
                    h,
                    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                    std::ptr::null(),
                    0,
                    ext_buf.as_mut_ptr() as *mut _,
                    ext_buf.len() as u32,
                    &mut ret,
                    std::ptr::null_mut(),
                ) != 0
                {
                    let extents = &*(ext_buf.as_ptr() as *const VOLUME_DISK_EXTENTS);
                    if extents.NumberOfDiskExtents > 0 {
                        let d_idx = extents.Extents[0].DiskNumber;
                        let root_w = to_wide(&format!("{}:\\", letter));
                        let mut label_buf = [0u16; 261];
                        let label_ok = GetVolumeInformationW(
                            root_w.as_ptr(),
                            label_buf.as_mut_ptr(),
                            label_buf.len() as u32,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            0,
                        );
                        let label = if label_ok != 0 {
                            let len = label_buf.iter().position(|&c| c == 0).unwrap_or(0);
                            String::from_utf16_lossy(&label_buf[..len]).trim().to_string()
                        } else {
                            String::new()
                        };
                        let vol_str = if label.is_empty() {
                            format!("{}:", letter)
                        } else {
                            format!("{}: [{}]", letter, label)
                        };
                        disk_volumes
                            .entry(d_idx)
                            .or_default()
                            .push(vol_str);
                    }
                }
                CloseHandle(h);
            }
        }
    }

    let mut result = Vec::new();
    for index in 0..16u32 {
        let dev_path = format!(r"\\.\PhysicalDrive{}", index);
        let wide = to_wide(&dev_path);
        unsafe {
            let h = CreateFileW(
                wide.as_ptr(),
                0, // Query metadata with zero access rights (works even more reliably)
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if h == INVALID_HANDLE_VALUE {
                continue;
            }

            // 1. Disk size via IOCTL_DISK_GET_DRIVE_GEOMETRY_EX
            let mut geom_buf = [0u8; 256];
            let mut bytes_ret = 0u32;
            let mut size_bytes = 0u64;
            if DeviceIoControl(
                h,
                IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                std::ptr::null(),
                0,
                geom_buf.as_mut_ptr() as *mut _,
                geom_buf.len() as u32,
                &mut bytes_ret,
                std::ptr::null_mut(),
            ) != 0
            {
                let geom = &*(geom_buf.as_ptr() as *const DISK_GEOMETRY_EX);
                size_bytes = geom.DiskSize.max(0) as u64;
            }

            // 2. Model & BusType via IOCTL_STORAGE_QUERY_PROPERTY
            let mut query: STORAGE_PROPERTY_QUERY = std::mem::zeroed();
            query.PropertyId = 0; // StorageDeviceProperty
            query.QueryType = 0; // PropertyStandardQuery
            let mut prop_buf = [0u8; 1024];
            let mut model = format!("PhysicalDrive{index}");
            let mut bus_type = "Unknown".to_string();

            if DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query as *const _ as *const _,
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                prop_buf.as_mut_ptr() as *mut _,
                prop_buf.len() as u32,
                &mut bytes_ret,
                std::ptr::null_mut(),
            ) != 0
            {
                let desc = &*(prop_buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR);
                let mut parts = Vec::new();
                if desc.VendorIdOffset != 0 && (desc.VendorIdOffset as usize) < prop_buf.len() {
                    if let Some(s) = read_cstr(&prop_buf[desc.VendorIdOffset as usize..]) {
                        if !s.is_empty() {
                            parts.push(s);
                        }
                    }
                }
                if desc.ProductIdOffset != 0 && (desc.ProductIdOffset as usize) < prop_buf.len() {
                    if let Some(s) = read_cstr(&prop_buf[desc.ProductIdOffset as usize..]) {
                        if !s.is_empty() {
                            parts.push(s);
                        }
                    }
                }
                if !parts.is_empty() {
                    model = parts.join(" ");
                }
                bus_type = match desc.BusType {
                    1 => "SCSI",
                    3 => "ATA",
                    7 => "USB",
                    8 => "RAID",
                    10 => "SAS",
                    11 => "SATA",
                    12 => "SD",
                    14 => "Virtual",
                    17 => "NVMe",
                    _ => "Other",
                }
                .to_string();
            }

            // 3. Partition style via IOCTL_DISK_GET_DRIVE_LAYOUT_EX (needs read access if available, best effort)
            let mut layout_buf = [0u8; 4096];
            let mut partition_style = "RAW/Unknown".to_string();
            if DeviceIoControl(
                h,
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                std::ptr::null(),
                0,
                layout_buf.as_mut_ptr() as *mut _,
                layout_buf.len() as u32,
                &mut bytes_ret,
                std::ptr::null_mut(),
            ) != 0
                && bytes_ret >= 4
            {
                let style = u32::from_ne_bytes([
                    layout_buf[0],
                    layout_buf[1],
                    layout_buf[2],
                    layout_buf[3],
                ]);
                partition_style = if style == PARTITION_STYLE_GPT as u32 {
                    "GPT".to_string()
                } else if style == PARTITION_STYLE_MBR as u32 {
                    "MBR".to_string()
                } else {
                    "RAW".to_string()
                };
            }

            CloseHandle(h);

            result.push(DiskInfo {
                index,
                model,
                size_bytes,
                bus_type,
                partition_style,
                volumes: disk_volumes.remove(&index).unwrap_or_default(),
            });
        }
    }

    result
}

fn read_cstr(slice: &[u8]) -> Option<String> {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let s = String::from_utf8_lossy(&slice[..end]).trim().to_string();
    Some(s)
}

#[cfg(windows)]
fn enumerate_disks_wmic_fallback() -> Vec<DiskInfo> {
    let mut result = Vec::new();
    if let Ok(out) = Command::new("wmic")
        .args(["diskdrive", "get", "Index,Model,Size,InterfaceType", "/format:csv"])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.trim().split(',').collect();
            if cols.len() >= 5 {
                if let Ok(idx) = cols[1].trim().parse::<u32>() {
                    let bus = cols[2].trim().to_string();
                    let model = cols[3].trim().to_string();
                    let size = cols[4].trim().parse::<u64>().unwrap_or(0);
                    result.push(DiskInfo {
                        index: idx,
                        model,
                        size_bytes: size,
                        bus_type: bus,
                        partition_style: "Unknown".to_string(),
                        volumes: Vec::new(),
                    });
                }
            }
        }
    }
    result
}
