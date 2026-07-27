use crate::calldata::{is_max_uint, is_zero, selector_of, to_checksum, uint_to_string, Call};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warn,
    Danger,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warn => "warn",
            Severity::Danger => "danger",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: Severity,
    pub message: String,
}

/// what the wallet knows about the transaction it is about to sign
#[derive(Debug, Clone, Default)]
pub struct Tx {
    pub to: Option<[u8; 20]>,
    pub value: Option<[u8; 32]>,
    pub data: Vec<u8>,
    /// set if you looked the address up. None means unknown
    pub to_is_contract: Option<bool>,
    /// unix seconds, for deadline checks
    pub now: Option<u64>,
}

pub fn lint(tx: &Tx) -> Vec<Finding> {
    let mut out = Vec::new();

    if tx.to.is_none() && !tx.data.is_empty() {
        out.push(Finding {
            rule: "contract-creation",
            severity: Severity::Warn,
            message: "no to address, this deploys a contract".into(),
        });
    }

    if tx.data.is_empty() {
        return out;
    }

    let call = match Call::parse(&tx.data) {
        Some(c) => c,
        None => {
            out.push(Finding {
                rule: "truncated-calldata",
                severity: Severity::Danger,
                message: format!("{} bytes of calldata, too short for a selector", tx.data.len()),
            });
            return out;
        }
    };

    if !call.trailing.is_empty() {
        out.push(Finding {
            rule: "trailing-bytes",
            severity: Severity::Warn,
            message: format!(
                "{} bytes after the last full word, calldata is not abi aligned",
                call.trailing.len()
            ),
        });
    }

    check_approve(&call, tx, &mut out);
    check_permit(&call, tx, &mut out);
    check_transfer(&call, tx, &mut out);
    check_delegate(&call, tx, &mut out);
    check_value_to_nonpayable(&call, tx, &mut out);

    out.sort_by(|a, b| b.severity.cmp(&a.severity));
    out
}

fn check_approve(call: &Call, tx: &Tx, out: &mut Vec<Finding>) {
    let approve = selector_of("approve(address,uint256)");
    let inc = selector_of("increaseAllowance(address,uint256)");
    if call.selector != approve && call.selector != inc {
        return;
    }

    let spender = call.address(0);
    let amount = call.uint(1);

    if let Some(a) = amount {
        if is_max_uint(&a) {
            out.push(Finding {
                rule: "infinite-approval",
                severity: Severity::Danger,
                message: "approves 2^256-1, the spender can move the whole balance forever".into(),
            });
        }
    }

    if let Some(s) = spender {
        if s == [0u8; 20] {
            out.push(Finding {
                rule: "approve-to-zero-address",
                severity: Severity::Danger,
                message: "spender is the zero address".into(),
            });
        } else if tx.to_is_contract == Some(false) {
            // an eoa cannot call transferFrom, so this allowance is either a
            // mistake or a phishing setup
            out.push(Finding {
                rule: "approve-to-eoa",
                severity: Severity::Danger,
                message: format!(
                    "spender {} has no code, an eoa cannot spend an allowance",
                    to_checksum(&s)
                ),
            });
        }
    }

    if call.selector == inc {
        out.push(Finding {
            rule: "increase-allowance",
            severity: Severity::Info,
            message: "adds to the existing allowance instead of replacing it".into(),
        });
    }
}

fn check_permit(call: &Call, tx: &Tx, out: &mut Vec<Finding>) {
    // permit(owner,spender,value,deadline,v,r,s)
    let permit = selector_of("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)");
    if call.selector != permit {
        return;
    }

    if let Some(v) = call.uint(2) {
        if is_max_uint(&v) {
            out.push(Finding {
                rule: "infinite-permit",
                severity: Severity::Danger,
                message: "permit signs an unlimited allowance".into(),
            });
        }
    }

    if let Some(d) = call.uint(3) {
        if is_max_uint(&d) {
            out.push(Finding {
                rule: "permit-never-expires",
                severity: Severity::Danger,
                message: "deadline is 2^256-1, this signature never expires".into(),
            });
        } else if let Some(now) = tx.now {
            // only the low 8 bytes can be a sane timestamp
            if d[..24].iter().all(|&b| b == 0) {
                let mut secs = [0u8; 8];
                secs.copy_from_slice(&d[24..]);
                let deadline = u64::from_be_bytes(secs);
                if deadline > now + 60 * 60 * 24 * 365 {
                    out.push(Finding {
                        rule: "permit-far-future-deadline",
                        severity: Severity::Warn,
                        message: format!("deadline is {} seconds away, over a year", deadline - now),
                    });
                }
            }
        }
    }
}

fn check_transfer(call: &Call, _tx: &Tx, out: &mut Vec<Finding>) {
    let transfer = selector_of("transfer(address,uint256)");
    let transfer_from = selector_of("transferFrom(address,address,uint256)");

    let (recipient, amount) = if call.selector == transfer {
        (call.address(0), call.uint(1))
    } else if call.selector == transfer_from {
        (call.address(1), call.uint(2))
    } else {
        return;
    };

    if let Some(r) = recipient {
        if r == [0u8; 20] {
            out.push(Finding {
                rule: "transfer-to-zero-address",
                severity: Severity::Danger,
                message: "recipient is the zero address, the tokens are burned".into(),
            });
        }
    }

    if let Some(a) = amount {
        if is_zero(&a) {
            out.push(Finding {
                rule: "zero-amount",
                severity: Severity::Info,
                message: "amount is zero".into(),
            });
        }
    }
}

fn check_delegate(call: &Call, _tx: &Tx, out: &mut Vec<Finding>) {
    // eip-7702 and proxy style handover
    for (sig, rule, msg) in [
        (
            "setImplementation(address)",
            "proxy-implementation-change",
            "changes the proxy implementation, all future calls run new code",
        ),
        (
            "upgradeTo(address)",
            "proxy-upgrade",
            "upgrades the proxy implementation",
        ),
        (
            "upgradeToAndCall(address,bytes)",
            "proxy-upgrade-and-call",
            "upgrades the proxy and calls into the new code in one step",
        ),
        (
            "transferOwnership(address)",
            "ownership-transfer",
            "hands ownership of the contract to another address",
        ),
    ] {
        if call.selector == selector_of(sig) {
            out.push(Finding { rule, severity: Severity::Danger, message: msg.into() });
        }
    }
}

fn check_value_to_nonpayable(call: &Call, tx: &Tx, out: &mut Vec<Finding>) {
    let value = match tx.value {
        Some(v) if !is_zero(&v) => v,
        _ => return,
    };

    // these erc20 entry points are never payable
    for sig in [
        "transfer(address,uint256)",
        "approve(address,uint256)",
        "transferFrom(address,address,uint256)",
    ] {
        if call.selector == selector_of(sig) {
            out.push(Finding {
                rule: "value-to-nonpayable",
                severity: Severity::Danger,
                message: format!(
                    "sends {} wei to {}, which is not payable, the call reverts and the gas is gone",
                    uint_to_string(&value),
                    sig
                ),
            });
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calldata::from_hex;

    fn word_addr(b: u8) -> Vec<u8> {
        let mut v = vec![0u8; 12];
        v.extend_from_slice(&[b; 20]);
        v
    }

    fn call(sig: &str, words: Vec<Vec<u8>>) -> Vec<u8> {
        let mut d = selector_of(sig).to_vec();
        for w in words {
            d.extend_from_slice(&w);
        }
        d
    }

    fn has(f: &[Finding], rule: &str) -> bool {
        f.iter().any(|x| x.rule == rule)
    }

    #[test]
    fn flags_an_infinite_approval() {
        let data = call("approve(address,uint256)", vec![word_addr(0x11), vec![0xff; 32]]);
        let f = lint(&Tx { data, to: Some([0xaa; 20]), ..Default::default() });
        assert!(has(&f, "infinite-approval"));
        assert_eq!(f[0].severity, Severity::Danger);
    }

    #[test]
    fn a_normal_approval_is_clean() {
        let mut amt = vec![0u8; 31];
        amt.push(100);
        let data = call("approve(address,uint256)", vec![word_addr(0x11), amt]);
        let f = lint(&Tx { data, to: Some([0xaa; 20]), ..Default::default() });
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn flags_approving_an_eoa() {
        let mut amt = vec![0u8; 31];
        amt.push(100);
        let data = call("approve(address,uint256)", vec![word_addr(0x22), amt]);
        let f = lint(&Tx { data, to: Some([0xaa; 20]), to_is_contract: Some(false), ..Default::default() });
        assert!(has(&f, "approve-to-eoa"));
    }

    #[test]
    fn does_not_flag_an_eoa_when_code_is_unknown() {
        let mut amt = vec![0u8; 31];
        amt.push(100);
        let data = call("approve(address,uint256)", vec![word_addr(0x22), amt]);
        let f = lint(&Tx { data, to: Some([0xaa; 20]), to_is_contract: None, ..Default::default() });
        assert!(!has(&f, "approve-to-eoa"));
    }

    #[test]
    fn flags_a_permit_that_never_expires() {
        let data = call(
            "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
            vec![word_addr(1), word_addr(2), vec![0xff; 32], vec![0xff; 32], vec![0; 32], vec![0; 32], vec![0; 32]],
        );
        let f = lint(&Tx { data, to: Some([0xaa; 20]), ..Default::default() });
        assert!(has(&f, "infinite-permit"));
        assert!(has(&f, "permit-never-expires"));
    }

    #[test]
    fn flags_a_far_future_permit_deadline() {
        let mut deadline = vec![0u8; 24];
        // now + 10 years
        deadline.extend_from_slice(&(2_000_000_000u64 + 315_360_000).to_be_bytes());
        let mut amt = vec![0u8; 31];
        amt.push(5);
        let data = call(
            "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
            vec![word_addr(1), word_addr(2), amt, deadline, vec![0; 32], vec![0; 32], vec![0; 32]],
        );
        let f = lint(&Tx { data, to: Some([0xaa; 20]), now: Some(2_000_000_000), ..Default::default() });
        assert!(has(&f, "permit-far-future-deadline"));
    }

    #[test]
    fn flags_transfer_to_zero() {
        let mut amt = vec![0u8; 31];
        amt.push(1);
        let data = call("transfer(address,uint256)", vec![vec![0u8; 32], amt]);
        let f = lint(&Tx { data, to: Some([0xaa; 20]), ..Default::default() });
        assert!(has(&f, "transfer-to-zero-address"));
    }

    #[test]
    fn flags_eth_sent_to_a_nonpayable_erc20_call() {
        let mut amt = vec![0u8; 31];
        amt.push(1);
        let data = call("transfer(address,uint256)", vec![word_addr(0x11), amt]);
        let mut value = [0u8; 32];
        value[31] = 100;
        let f = lint(&Tx { data, to: Some([0xaa; 20]), value: Some(value), ..Default::default() });
        assert!(has(&f, "value-to-nonpayable"));
    }

    #[test]
    fn flags_proxy_upgrades_and_ownership() {
        for (sig, rule) in [
            ("upgradeTo(address)", "proxy-upgrade"),
            ("transferOwnership(address)", "ownership-transfer"),
            ("setImplementation(address)", "proxy-implementation-change"),
        ] {
            let data = call(sig, vec![word_addr(0x33)]);
            let f = lint(&Tx { data, to: Some([0xaa; 20]), ..Default::default() });
            assert!(has(&f, rule), "{sig}");
        }
    }

    #[test]
    fn flags_truncated_calldata() {
        let f = lint(&Tx { data: vec![1, 2, 3], to: Some([0xaa; 20]), ..Default::default() });
        assert!(has(&f, "truncated-calldata"));
    }

    #[test]
    fn flags_misaligned_calldata() {
        let mut data = call("transfer(address,uint256)", vec![word_addr(1), vec![0u8; 32]]);
        data.push(0xaa);
        let f = lint(&Tx { data, to: Some([0xaa; 20]), ..Default::default() });
        assert!(has(&f, "trailing-bytes"));
    }

    #[test]
    fn flags_contract_creation() {
        let f = lint(&Tx { to: None, data: vec![0x60, 0x80, 0x60, 0x40], ..Default::default() });
        assert!(has(&f, "contract-creation"));
    }

    #[test]
    fn a_plain_eth_send_is_clean() {
        let f = lint(&Tx { to: Some([1u8; 20]), value: Some([0u8; 32]), ..Default::default() });
        assert!(f.is_empty());
    }

    #[test]
    fn danger_sorts_above_info() {
        let data = call("increaseAllowance(address,uint256)", vec![word_addr(1), vec![0xff; 32]]);
        let f = lint(&Tx { data, to: Some([0xaa; 20]), ..Default::default() });
        assert_eq!(f[0].severity, Severity::Danger);
        assert_eq!(f.last().unwrap().severity, Severity::Info);
    }

    #[test]
    fn parses_a_real_infinite_approval() {
        // usdc approve to a router, 2^256-1, straight off mainnet shape
        let raw = "095ea7b30000000000000000000000007a250d5630b4cf539739df2c5dacb4c659f2488dffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let f = lint(&Tx { data: from_hex(raw).unwrap(), to: Some([0xaa; 20]), ..Default::default() });
        assert!(has(&f, "infinite-approval"));
    }
}
