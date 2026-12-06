pub mod crypto;
pub mod protocol;
pub mod stun_punch;
pub mod tls_ws;
pub mod tunnel;
pub mod wim;

#[cfg(test)]
mod tests {
    use crate::crypto::E2eeKeyPair;
    use crate::protocol::{FrameKind, ScreenFramePacket, TunnelFrame};
    use crate::wim::{inspect_wim_file, WimFormat};

    #[test]
    fn test_e2ee_roundtrip_and_replay_guard() {
        let m_kp = E2eeKeyPair::generate();
        let a_kp = E2eeKeyPair::generate();
        let m_pub = m_kp.public_b64.clone();
        let a_pub = a_kp.public_b64.clone();

        let sid = "0123456789abcdef0123456789abcdef";
        let mut m_cipher = m_kp.derive_cipher(&a_pub, sid, true).unwrap();
        let mut a_cipher = a_kp.derive_cipher(&m_pub, sid, false).unwrap();

        let ct = m_cipher.encrypt(b"hello-winpe-stream").unwrap();
        let pt = a_cipher.decrypt(&ct).unwrap();
        assert_eq!(pt, b"hello-winpe-stream");

        // Replay must fail!
        assert!(a_cipher.decrypt(&ct).is_err());

        // Reverse direction uses independent key
        let ct2 = a_cipher.encrypt(b"screen-jpeg-tile").unwrap();
        let pt2 = m_cipher.decrypt(&ct2).unwrap();
        assert_eq!(pt2, b"screen-jpeg-tile");
    }

    #[test]
    fn test_tunnel_and_screen_framing() {
        let pkt = ScreenFramePacket {
            screen_w: 1920,
            screen_h: 1080,
            x: 128,
            y: 64,
            w: 256,
            h: 128,
            is_full: false,
            jpeg: vec![0xFF, 0xD8, 0xFF, 0xD9],
        };
        let raw = pkt.to_bytes();
        let frame = TunnelFrame {
            kind: FrameKind::ScreenFrame,
            payload: raw,
        };
        let wire = frame.encode();
        let decoded = TunnelFrame::decode(&wire).unwrap();
        assert_eq!(decoded.kind, FrameKind::ScreenFrame);
        let pkt2 = ScreenFramePacket::from_bytes(&decoded.payload).unwrap();
        assert_eq!(pkt2.screen_w, 1920);
        assert_eq!(pkt2.x, 128);
        assert!(!pkt2.is_full);
        assert_eq!(pkt2.jpeg, vec![0xFF, 0xD8, 0xFF, 0xD9]);
    }

    #[test]
    fn test_wim_header_detection() {
        let dir = std::env::temp_dir().join("pe_common_wim_test");
        let _ = std::fs::create_dir_all(&dir);

        let p_pip = dir.join("p.wim");
        std::fs::write(&p_pip, b"WLPWM\0\0\0rest").unwrap();
        let i_pip = inspect_wim_file(&p_pip).unwrap();
        assert_eq!(i_pip.format, WimFormat::PipableWim);
        assert!(!i_pip.is_drm_suspected);

        let p_std = dir.join("s.wim");
        std::fs::write(&p_std, b"MSWIM\0\0\0rest").unwrap();
        let i_std = inspect_wim_file(&p_std).unwrap();
        assert_eq!(i_std.format, WimFormat::StandardWim);
        assert!(!i_std.is_drm_suspected);

        let p_drm = dir.join("d.wim");
        std::fs::write(&p_drm, b"DRM_ENC_HEADER").unwrap();
        let i_drm = inspect_wim_file(&p_drm).unwrap();
        assert_eq!(i_drm.format, WimFormat::UnknownOrEncrypted);
        assert!(i_drm.is_drm_suspected);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
