//! Random trailers off, no header protection, S2 = S4 + 4: a 64-byte packet
//! makes a transport datagram of a handshake response's exact size, and the
//! receiver reads the type window over the receiver index.
use super::*;
use crate::amnezia::HeaderRange;

fn config() -> Amnezia3Config {
    let mut c = Amnezia3Config::wireguard_compatible();
    c.paddings = PaddingConfig::new(40, 24, 60, 20).unwrap();
    c.headers = HeaderConfig::new(
        HeaderRange::new(100_000_000, 600_000_000).unwrap(),
        HeaderRange::new(700_000_000, 760_000_000).unwrap(),
        HeaderRange::new(1_000_000_000, 1_005_000_000).unwrap(),
        HeaderRange::new(1_100_000_000, 1_100_500_000).unwrap(),
    )
    .unwrap();
    c
}

fn write(r: TunnResult<'_>) -> Vec<u8> {
    match r {
        TunnResult::WriteToNetwork(b) => b.to_vec(),
        _ => panic!("expected a datagram"),
    }
}

#[test]
fn data_of_a_handshake_size_is_delivered() {
    let c = config();
    let ka = x25519_dalek::StaticSecret::random();
    let kb = x25519_dalek::StaticSecret::random();
    let (pa, pb) = (
        x25519_dalek::PublicKey::from(&ka),
        x25519_dalek::PublicKey::from(&kb),
    );
    let mut a = Tunn::new_with_amnezia3(ka, pb, None, None, 1, None, c.clone()).unwrap();
    // b's session indices fall in H2.
    let mut b =
        Tunn::new_with_amnezia3(kb, pa, None, None, 730_000_000 >> 8, None, c.clone()).unwrap();
    let mut buf = vec![0u8; 2048];
    let init = write(a.format_handshake_initiation(&mut buf, false));
    let resp = write(b.decapsulate(None, &init, &mut buf));
    let keepalive = write(a.decapsulate(None, &resp, &mut buf));
    assert!(matches!(
        b.decapsulate(None, &keepalive, &mut buf),
        TunnResult::Done
    ));

    let h = etherparse::PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64).udp(1, 2);
    let mut packet = Vec::new();
    h.write(&mut packet, &[7u8; 36]).unwrap();
    assert_eq!(packet.len(), 64);

    let classifier = PacketClassifier::from_config(&c);
    let mut out = vec![0u8; 2048];
    for _ in 0..1000 {
        let d = write(a.encapsulate(&packet, &mut out));
        assert_ne!(d.len(), 24 + HANDSHAKE_RESP_SZ);
        assert_eq!(classifier.classify(&d).unwrap().msg_size, None);
        let mut rx = vec![0u8; 2048];
        match b.decapsulate(None, &d, &mut rx) {
            TunnResult::WriteToTunnelV4(p, _) => assert_eq!(p, &packet[..]),
            _ => panic!("not delivered"),
        }
    }
}

#[test]
fn session_indices_of_a_handshake_range_are_detected() {
    let h = config().headers;
    let index = 730_000_000u32 >> 8;
    assert!(h.reads_as_handshake(HeaderRange {
        start: index << 8,
        end: index << 8 | 0xff
    }));
    let index = 650_000_000u32 >> 8;
    assert!(!h.reads_as_handshake(HeaderRange {
        start: index << 8,
        end: index << 8 | 0xff
    }));
}
