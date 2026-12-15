//! `stepup.json` (crypto.md §8.2, IP-4): the derived step-up challenge and the check another device
//! runs on a step-up assertion. Expected values come from the independent generator
//! `tests/vectors/gen/stepup_vectors.py` (hashlib, pyca/cryptography).

use pvault_core::device::{
    StepUpAssertion, StepUpPurpose, stepup_challenge, verify_stepup_assertion,
};
use pvault_core::encoding::{AccountId, DeviceId};
use serde_json::Value;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/stepup.json")).unwrap()
}

#[test]
fn challenges_match_the_generator() {
    let v = vectors();
    for c in v["challenges"].as_array().unwrap() {
        let got = stepup_challenge(
            &arr(c["nonce"].as_str().unwrap()),
            StepUpPurpose::from_name(c["purpose"].as_str().unwrap()).unwrap(),
            &hex(c["target"].as_str().unwrap()),
            &AccountId::from_bytes(arr(c["account_id"].as_str().unwrap())),
            &DeviceId::from_bytes(arr(c["device_id"].as_str().unwrap())),
        );
        assert_eq!(
            got.to_vec(),
            hex(c["challenge"].as_str().unwrap()),
            "{}",
            c["name"]
        );
    }
}

#[test]
fn assertion_verifies_and_every_change_fails() {
    let v = vectors();
    let a = &v["assertion"];
    let c = &v["challenges"][a["case"].as_u64().unwrap() as usize];
    let field = |o: &Value, k: &str| o.get(k).and_then(Value::as_str).map(str::to_owned);
    let run = |over: &Value| {
        let pick = |k: &str| {
            field(over, k)
                .or_else(|| field(a, k))
                .or_else(|| field(c, k))
                .unwrap()
        };
        let (ad, cdj, sig) = (
            hex(&pick("authenticator_data")),
            hex(&pick("client_data_json")),
            hex(&pick("signature")),
        );
        verify_stepup_assertion(
            &StepUpAssertion {
                authenticator_data: &ad,
                client_data_json: &cdj,
                signature: &sig,
            },
            &hex(&pick("public_key")),
            &pick("rp_id"),
            &arr(&pick("nonce")),
            StepUpPurpose::from_name(&pick("purpose")).unwrap(),
            &hex(&pick("target")),
            &AccountId::from_bytes(arr(&pick("account_id"))),
            &DeviceId::from_bytes(arr(&pick("device_id"))),
        )
    };
    run(&Value::Null).unwrap();
    for f in a["fail"].as_array().unwrap() {
        assert!(run(f).is_err(), "{}", f["why"]);
    }
}
