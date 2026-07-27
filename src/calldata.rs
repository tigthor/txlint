use sha3::{Digest, Keccak256};

/// a decoded call. args are raw 32 byte words, we do not guess abi types
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub selector: [u8; 4],
    pub words: Vec<[u8; 32]>,
    pub trailing: Vec<u8>,
}

impl Call {
    pub fn parse(data: &[u8]) -> Option<Call> {
        if data.len() < 4 {
            return None;
        }
        let mut selector = [0u8; 4];
        selector.copy_from_slice(&data[..4]);

        let body = &data[4..];
        let full = body.len() / 32;
        let mut words = Vec::with_capacity(full);
        for i in 0..full {
            let mut w = [0u8; 32];
            w.copy_from_slice(&body[i * 32..(i + 1) * 32]);
            words.push(w);
        }
        Some(Call { selector, words, trailing: body[full * 32..].to_vec() })
    }

    pub fn selector_hex(&self) -> String {
        format!("0x{}", hex(&self.selector))
    }

    /// a word read as an address. the top 12 bytes must be zero or it is not one
    pub fn address(&self, i: usize) -> Option<[u8; 20]> {
        let w = self.words.get(i)?;
        if w[..12].iter().any(|&b| b != 0) {
            return None;
        }
        let mut a = [0u8; 20];
        a.copy_from_slice(&w[12..]);
        Some(a)
    }

    pub fn uint(&self, i: usize) -> Option<[u8; 32]> {
        self.words.get(i).copied()
    }
}

/// keccak256 of a signature, first 4 bytes
pub fn selector_of(signature: &str) -> [u8; 4] {
    let h = Keccak256::digest(signature.as_bytes());
    let mut s = [0u8; 4];
    s.copy_from_slice(&h[..4]);
    s
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    let t = s.strip_prefix("0x").unwrap_or(s);
    if t.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(t.len() / 2);
    let b = t.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = digit(b[i])?;
        let lo = digit(b[i + 1])?;
        out.push(hi << 4 | lo);
    }
    Some(out)
}

fn digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// eip-55 checksummed address
pub fn to_checksum(addr: &[u8; 20]) -> String {
    let lower = hex(addr);
    let h = hex(&Keccak256::digest(lower.as_bytes()));
    let mut out = String::from("0x");
    for (i, c) in lower.chars().enumerate() {
        let nibble = u8::from_str_radix(&h[i..i + 1], 16).unwrap_or(0);
        if c.is_ascii_alphabetic() && nibble >= 8 {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// true if every byte is 0xff, ie 2^256-1
pub fn is_max_uint(w: &[u8; 32]) -> bool {
    w.iter().all(|&b| b == 0xff)
}

pub fn is_zero(w: &[u8; 32]) -> bool {
    w.iter().all(|&b| b == 0)
}

/// leading zeros stripped, for readable output
pub fn uint_to_string(w: &[u8; 32]) -> String {
    let first = w.iter().position(|&b| b != 0).unwrap_or(31);
    format!("0x{}", hex(&w[first..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_match_the_known_ones() {
        assert_eq!(hex(&selector_of("transfer(address,uint256)")), "a9059cbb");
        assert_eq!(hex(&selector_of("approve(address,uint256)")), "095ea7b3");
        assert_eq!(hex(&selector_of("transferFrom(address,address,uint256)")), "23b872dd");
    }

    #[test]
    fn parses_a_transfer() {
        let mut data = selector_of("transfer(address,uint256)").to_vec();
        data.extend_from_slice(&[0u8; 12]);
        data.extend_from_slice(&[0x11u8; 20]);
        data.extend_from_slice(&[0u8; 32]);
        let c = Call::parse(&data).unwrap();
        assert_eq!(c.selector_hex(), "0xa9059cbb");
        assert_eq!(c.words.len(), 2);
        assert_eq!(c.address(0).unwrap(), [0x11u8; 20]);
    }

    #[test]
    fn rejects_a_dirty_address_word() {
        let mut data = selector_of("transfer(address,uint256)").to_vec();
        data.extend_from_slice(&[0xffu8; 32]);
        data.extend_from_slice(&[0u8; 32]);
        let c = Call::parse(&data).unwrap();
        assert!(c.address(0).is_none());
    }

    #[test]
    fn checksums_like_eip55() {
        let a = from_hex("5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap();
        let mut arr = [0u8; 20];
        arr.copy_from_slice(&a);
        assert_eq!(to_checksum(&arr), "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
    }

    #[test]
    fn spots_max_uint() {
        assert!(is_max_uint(&[0xff; 32]));
        assert!(!is_max_uint(&[0xfe; 32]));
        assert!(is_zero(&[0; 32]));
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(from_hex("0xdeadbeef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(from_hex("deadbeef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(from_hex("0xabc").is_none());
        assert!(from_hex("0xzz").is_none());
    }

    #[test]
    fn short_data_is_not_a_call() {
        assert!(Call::parse(&[1, 2, 3]).is_none());
    }
}
