# txlint

lint evm transactions before you sign. catches the patterns that drain wallets.

no rpc, no abi files, no network. give it the bytes you are about to sign.

```
cargo install txlint          # cli
txlint = "0.1"                # lib
```

## use

```
$ txlint 0x095ea7b30000000000000000000000007a250d5630b4cf539739df2c5dacb4c659f2488dffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
danger  infinite-approval            approves 2^256-1, the spender can move the whole balance forever
```

exit code is `1` when anything is `danger`, so it drops straight into a pre-sign hook or CI.

```rust
use txlint::{lint, Tx, Severity};

let findings = lint(&Tx {
    to: Some(token),
    data: calldata,
    to_is_contract: Some(false),   // if you looked it up
    now: Some(unix_seconds),       // enables deadline checks
    ..Default::default()
});

if findings.iter().any(|f| f.severity == Severity::Danger) {
    refuse();
}
```

## rules

| rule | severity | |
|---|---|---|
| `infinite-approval` | danger | `approve` of 2^256-1 |
| `approve-to-eoa` | danger | spender has no code, an eoa cannot spend an allowance |
| `approve-to-zero-address` | danger | |
| `infinite-permit` | danger | `permit` signs an unlimited allowance |
| `permit-never-expires` | danger | deadline is 2^256-1 |
| `permit-far-future-deadline` | warn | deadline over a year out |
| `transfer-to-zero-address` | danger | tokens are burned |
| `value-to-nonpayable` | danger | eth sent to `transfer`/`approve`/`transferFrom`, reverts and eats the gas |
| `proxy-upgrade` `proxy-upgrade-and-call` `proxy-implementation-change` | danger | all future calls run new code |
| `ownership-transfer` | danger | |
| `truncated-calldata` | danger | too short for a selector |
| `trailing-bytes` | warn | not abi aligned |
| `contract-creation` | warn | no `to` |
| `increase-allowance` | info | adds instead of replaces |
| `zero-amount` | info | |

findings come back sorted, danger first.

## why not just decode with an abi

you do not have the abi for the contract a phishing site just told you to sign. txlint works off the selector and the raw words, so it is useful exactly when you know least.

it never says a transaction is safe. it says which known-bad shapes it matched.

## unknowns are not warnings

`to_is_contract: None` means you did not check, so `approve-to-eoa` stays quiet. the linter only asserts what it was told. no rpc calls happen inside it.

## licence

MIT
