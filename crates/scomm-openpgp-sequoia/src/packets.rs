//! What the packets of a message, signature or certificate say in public:
//! for the host's own rules (which key opens it, which algorithms it uses).

use scomm_openpgp_core::{OpenPgpError, Result};
use sequoia_openpgp::armor::{Reader, ReaderMode};
use sequoia_openpgp::packet::{Packet, Tag, SKESK};
use sequoia_openpgp::parse::{Dearmor, PacketParserBuilder, PacketParserResult, Parse};

/// More packets than any real message or certificate has.
const MAX_PACKETS: usize = 65_536;

/// One packet. A field the packet does not have, or that could not be read,
/// is `None`; a malformed packet has only its `tag`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacketHead {
    pub tag: u8,
    pub version: Option<u8>,
    /// Public-key algorithm.
    pub algorithm: Option<u8>,
    pub hash: Option<u8>,
    /// Cipher of a password-encrypted session key.
    pub cipher: Option<u8>,
    /// Key id or fingerprint of the recipient (none when hidden) or signer,
    /// lower-case hex. A signer's fingerprint goes before its key id.
    pub id: Option<String>,
}

/// The packets of `data`, binary or armored (its first message, else its
/// first armor block), up to the encrypted data. Nothing is decrypted,
/// decompressed or verified. Stops at the first part that cannot be read.
pub fn inspect_packets(data: &[u8]) -> Vec<PacketHead> {
    let mut heads = Vec::new();
    let builder = match armor_start(data) {
        Some(at) => PacketParserBuilder::from_reader(Reader::from_reader(
            &data[at..],
            ReaderMode::Tolerant(None),
        )),
        None => PacketParserBuilder::from_bytes(data),
    };
    let mut next = builder.and_then(|b| b.dearmor(Dearmor::Disabled).build());
    while let Ok(PacketParserResult::Some(parser)) = next {
        heads.push(head(&parser.packet));
        let encrypted = matches!(parser.packet.tag(), Tag::SED | Tag::SEIP | Tag::AED);
        if encrypted || heads.len() == MAX_PACKETS {
            break;
        }
        next = parser.next().map(|(_, rest)| rest);
    }
    heads
}

/// Refuses a key or message, binary or armored, that needs an algorithm Scomm
/// removed: IDEA, CAST5, Blowfish or Twofish for a password-encrypted session
/// key, or RIPEMD-160 for a signature. The cipher of a message encrypted to a
/// key is known only once the message is open.
pub fn refuse_removed_algorithms(data: &[u8]) -> Result<()> {
    const RIPEMD160: Option<u8> = Some(3);
    let removed = inspect_packets(data).iter().any(|p| match p.tag {
        3 => p.version == Some(4) && matches!(p.cipher, Some(1 | 3 | 4 | 10)),
        2 => p.version == Some(4) && p.hash == RIPEMD160,
        4 => p.hash == RIPEMD160,
        _ => false,
    });
    if removed {
        return Err(OpenPgpError::UnsupportedAlgorithm("removed".into()));
    }
    Ok(())
}

/// Where the armor in `data` begins. A binary packet has its first bit set,
/// and so has text that starts with a byte order mark or an accent.
fn armor_start(data: &[u8]) -> Option<usize> {
    if data.first()? & 0x80 != 0 && std::str::from_utf8(data).is_err() {
        return None;
    }
    let find = |mark: &[u8]| data.windows(mark.len()).position(|w| w == mark);
    find(b"-----BEGIN PGP MESSAGE-----").or_else(|| find(b"-----BEGIN PGP "))
}

fn head(packet: &Packet) -> PacketHead {
    let mut head = PacketHead {
        tag: packet.tag().into(),
        version: packet.version(),
        ..Default::default()
    };
    match packet {
        Packet::PKESK(p) => {
            head.algorithm = Some(p.pk_algo().into());
            head.id = p.recipient().map(|h| hex(h.as_bytes()));
        }
        Packet::SKESK(SKESK::V4(s)) => head.cipher = Some(s.symmetric_algo().into()),
        Packet::SKESK(SKESK::V6(s)) => head.cipher = Some(s.symmetric_algo().into()),
        Packet::OnePassSig(s) => {
            head.algorithm = Some(s.pk_algo().into());
            head.hash = Some(s.hash_algo().into());
            head.id = Some(hex(s.issuer().as_bytes()));
        }
        Packet::Signature(s) => {
            head.algorithm = Some(s.pk_algo().into());
            head.hash = Some(s.hash_algo().into());
            head.id = s.get_issuers().first().map(|h| hex(h.as_bytes()));
        }
        Packet::PublicKey(k) => head.algorithm = Some(k.pk_algo().into()),
        Packet::PublicSubkey(k) => head.algorithm = Some(k.pk_algo().into()),
        Packet::SecretKey(k) => head.algorithm = Some(k.pk_algo().into()),
        Packet::SecretSubkey(k) => head.algorithm = Some(k.pk_algo().into()),
        _ => {}
    }
    head
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
