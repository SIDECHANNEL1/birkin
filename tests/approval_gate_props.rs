//! Deterministic property-based tests (P1-P6) and Rust-vs-`birkin-kernel`
//! differential parity suite for `BirkinSpec.ApprovalGate`.

use birkin::approval_models::{
    ActionIntent, ActionTarget, Approval, ApprovalProducer, CanonicalJsonValue, Decision,
    DeleteTarget, GatePolicy, GateState, IntentInput, PriorWork, RejectReason,
};
use birkin::contracts::approval::{
    apply_guarded, apply_guarded_batch, build_signed_intent, compute_intent_digest,
    compute_payload_digest, decide, decide_batch,
};
use birkin::lean_kernel::{eval_kernel_approval_admit, eval_kernel_approval_batch_admit};
use std::collections::{BTreeMap, BTreeSet};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn gen_range(&mut self, hi: usize) -> usize {
        (self.next_u64() as usize) % hi.max(1)
    }
    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

fn cases_count() -> usize {
    std::env::var("BIRKIN_PROPTEST_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(200)
}

fn gen_target(rng: &mut SplitMix64, idx: usize) -> ActionTarget {
    match rng.gen_range(7) {
        0 => ActionTarget::Send {
            recipient: format!("user{idx}@example.com"),
            cc: if rng.gen_bool() {
                vec![format!("cc_b{idx}@example.com"), format!("cc_a{idx}@example.com")]
            } else {
                vec![]
            },
            subject: format!("Subject {idx}"),
        },
        1 => ActionTarget::Submit {
            url: format!("https://example.com/form/{idx}"),
            form_id: if rng.gen_bool() { Some(format!("f-{idx}")) } else { None },
        },
        2 => ActionTarget::Post {
            url: format!("https://social.example.com/post/{idx}"),
            account: format!("acct_{idx}"),
        },
        3 => match rng.gen_range(3) {
            0 => ActionTarget::Delete {
                resource: DeleteTarget::FilePath { path: format!("tmp/file_{idx}.txt") },
            },
            1 => ActionTarget::Delete {
                resource: DeleteTarget::RemoteUrl { url: format!("https://api.example.com/item/{idx}") },
            },
            _ => ActionTarget::Delete {
                resource: DeleteTarget::Account {
                    account: format!("acct_{idx}"),
                    resource_id: Some(format!("res_{idx}")),
                },
            },
        },
        4 => ActionTarget::Purchase {
            account: format!("billing_{idx}"),
            vendor_url: Some("https://shop.example.com/checkout".into()),
            amount_minor: (rng.gen_range(10_000) + 1) as u64,
            currency: ["USD", "JPY", "EUR"][rng.gen_range(3)].into(),
            item: format!("sku-{idx}"),
        },
        5 => ActionTarget::Push {
            remote_url: "https://github.com/org/repo.git".into(),
            branch: format!("feat/topic-{idx}"),
            commit_oid: format!("{idx:040x}"),
            force: rng.gen_bool(),
        },
        _ => ActionTarget::Merge {
            remote_url: "https://github.com/org/repo.git".into(),
            source_branch: format!("feat/src-{idx}"),
            target_branch: "main".into(),
            head_oid: format!("{idx:064x}"),
        },
    }
}

fn gen_payload(rng: &mut SplitMix64, idx: usize) -> CanonicalJsonValue {
    let mut inner = BTreeMap::new();
    inner.insert("seq".into(), CanonicalJsonValue::Int((idx as i128) - 5));
    inner.insert("flag".into(), CanonicalJsonValue::Bool(rng.gen_bool()));
    inner.insert("note".into(), CanonicalJsonValue::String(format!("payload-{idx}")));
    CanonicalJsonValue::Object(inner)
}

fn gen_intent(rng: &mut SplitMix64, idx: usize, created_at_ms: u64) -> ActionIntent {
    let target = gen_target(rng, idx);
    let payload = gen_payload(rng, idx);
    let nonce = format!("prop_nonce_{idx:08}_{:016x}", rng.next_u64());
    let sec = (created_at_ms / 1000) % 60;
    let min = (created_at_ms / 60_000) % 60;
    let created_at = format!("2027-01-02T06:{min:02}:{sec:02}Z");
    let mut intent = build_signed_intent(target, payload, (idx as u64) + 1, &created_at, &nonce).unwrap();
    intent.created_at_ms = created_at_ms;
    intent.intent_digest = compute_intent_digest(
        intent.schema_version,
        intent.kind,
        &intent.target,
        &intent.payload_digest,
        intent.turn_id,
        created_at_ms,
        &intent.nonce,
    )
    .unwrap();
    intent
}

fn gen_approval(rng: &mut SplitMix64, idx: usize, intent: &ActionIntent, now_ms: u64) -> Approval {
    let producer = match rng.gen_range(8) {
        0 => ApprovalProducer::Agent,
        1 => ApprovalProducer::ToolOutput,
        2 => ApprovalProducer::Document,
        _ => ApprovalProducer::UserConfirmAction,
    };
    let granted_at_ms = match rng.gen_range(5) {
        0 => intent.created_at_ms.saturating_sub(1000), // before intent
        1 => now_ms + 5000,                             // future
        _ => intent.created_at_ms + (rng.gen_range(5000) as u64),
    };
    let ttl_ms = match rng.gen_range(6) {
        0 => 0,
        1 => 301_000,
        _ => 120_000,
    };
    Approval {
        schema_version: 1,
        approval_id: format!("appr_prop_{idx:012}_{:08x}", rng.next_u64() as u32),
        producer,
        intent_digest: if rng.gen_range(6) == 0 {
            format!("sha256:{:064x}", idx + 999)
        } else {
            intent.intent_digest.clone()
        },
        turn_id: intent.turn_id,
        granted_at: "2027-01-02T06:00:05Z".into(),
        granted_at_ms,
        ttl_ms,
        consumed: rng.gen_range(8) == 0,
        revoked: rng.gen_range(8) == 0,
    }
}

#[test]
fn prop_p1_canonical_digest_determinism_and_sensitivity() {
    let mut rng = SplitMix64(0x517c_c1b7_2722_0a95);
    for idx in 0..cases_count() {
        let mut p1 = BTreeMap::new();
        p1.insert("z".into(), CanonicalJsonValue::Int(idx as i128));
        p1.insert("a".into(), CanonicalJsonValue::String("hello\nworld".into()));
        let mut p2 = BTreeMap::new();
        p2.insert("a".into(), CanonicalJsonValue::String("hello\nworld".into()));
        p2.insert("z".into(), CanonicalJsonValue::Int(idx as i128));
        assert_eq!(
            compute_payload_digest(&CanonicalJsonValue::Object(p1.clone())),
            compute_payload_digest(&CanonicalJsonValue::Object(p2))
        );

        let i_utc = build_signed_intent(
            gen_target(&mut rng, idx),
            CanonicalJsonValue::Object(p1.clone()),
            1,
            "2027-01-02T06:09:45Z",
            &format!("det_nonce_{idx:016}"),
        )
        .unwrap();
        let i_jst = build_signed_intent(
            gen_target_same(&i_utc.target),
            CanonicalJsonValue::Object(p1),
            1,
            "2027-01-02T15:09:45+09:00",
            &format!("det_nonce_{idx:016}"),
        )
        .unwrap();
        assert_eq!(i_utc.intent_digest, i_jst.intent_digest);

        let mut p_mut = BTreeMap::new();
        p_mut.insert("a".into(), CanonicalJsonValue::String("hello\nworld!".into()));
        p_mut.insert("z".into(), CanonicalJsonValue::Int(idx as i128));
        let i_mut = build_signed_intent(
            i_utc.target.clone(),
            CanonicalJsonValue::Object(p_mut),
            1,
            "2027-01-02T06:09:45Z",
            &format!("det_nonce_{idx:016}"),
        )
        .unwrap();
        assert_ne!(i_utc.intent_digest, i_mut.intent_digest);
    }
}

fn gen_target_same(t: &ActionTarget) -> ActionTarget {
    match t {
        ActionTarget::Send { recipient, cc, subject } => ActionTarget::Send {
            recipient: recipient.clone(),
            cc: cc.iter().rev().cloned().collect(),
            subject: subject.clone(),
        },
        other => other.clone(),
    }
}

#[test]
fn prop_p2_p3_p4_p5_soundness_completeness_linearity_and_prior_work() {
    let mut rng = SplitMix64(0xdead_beef_cafe_1234);
    let policy = GatePolicy::default();

    for idx in 0..cases_count() {
        let now_ms = 1_798_870_010_000u64;
        let intent = gen_intent(&mut rng, idx, now_ms - 5_000);
        let valid_appr = Approval {
            schema_version: 1,
            approval_id: format!("appr_valid_{idx:012}"),
            producer: ApprovalProducer::UserConfirmAction,
            intent_digest: intent.intent_digest.clone(),
            turn_id: intent.turn_id,
            granted_at: "2027-01-02T06:06:46Z".into(),
            granted_at_ms: now_ms - 4_000,
            ttl_ms: 120_000,
            consumed: false,
            revoked: false,
        };
        let state = GateState {
            approvals: vec![valid_appr],
            ..GateState::default()
        };
        // P3: valid tuple always admits
        let pw = PriorWork {
            draft_content: "draft".into(),
            draft_digest: "sha256:abc".into(),
            dispatched: vec![],
        };
        let (dec, st1, pw1) = apply_guarded(&policy, now_ms, &IntentInput::Parsed(intent.clone()), &state, &pw);
        assert_eq!(dec, Decision::Admit);
        assert_eq!(pw1.dispatched.len(), 1);
        assert_eq!(st1.consumed_approval_ids.len(), 1);

        // P4 & P5: re-presenting same intent rejects with IntentNonceReplayed and leaves state & PriorWork untouched
        let (dec2, st2, pw2) = apply_guarded(&policy, now_ms + 1000, &IntentInput::Parsed(intent), &st1, &pw1);
        assert_eq!(dec2, Decision::Reject(RejectReason::IntentNonceReplayed));
        assert_eq!(st2, st1);
        assert_eq!(pw2, pw1);

        // P4 supply bound across multi-step schedule
        let k = rng.gen_range(4) + 1;
        let mut sched_intents = Vec::new();
        let mut sched_approvals = Vec::new();
        for j in 0..k {
            let it = gen_intent(&mut rng, idx * 10 + j, now_ms - 2_000);
            sched_approvals.push(Approval {
                schema_version: 1,
                approval_id: format!("appr_sched_{idx:06}_{j:06}"),
                producer: ApprovalProducer::UserConfirmAction,
                intent_digest: it.intent_digest.clone(),
                turn_id: it.turn_id,
                granted_at: "2027-01-02T06:06:48Z".into(),
                granted_at_ms: now_ms - 1_000,
                ttl_ms: 120_000,
                consumed: false,
                revoked: false,
            });
            sched_intents.push(it);
        }
        let mut cur_state = GateState {
            approvals: sched_approvals,
            ..GateState::default()
        };
        let mut admitted_count = 0usize;
        let mut seen_nonces = BTreeSet::new();
        let mut seen_apprs = BTreeSet::new();
        for step in 0..(k + 2) {
            let inp = if step < k {
                IntentInput::Parsed(sched_intents[step].clone())
            } else {
                IntentInput::Parsed(sched_intents[0].clone())
            };
            let (d, next_s) = decide(&policy, now_ms, &inp, &cur_state);
            if d == Decision::Admit {
                admitted_count += 1;
                if let IntentInput::Parsed(ref it) = inp {
                    assert!(seen_nonces.insert(it.nonce.clone()));
                }
                assert!(seen_apprs.insert(next_s.consumed_approval_ids[0].clone()));
                cur_state = next_s;
            } else {
                assert_eq!(next_s, cur_state);
            }
        }
        assert!(admitted_count <= k);

        // P5: transactional batch rollback on trailing malformed element
        let mut batch_inputs: Vec<IntentInput> = sched_intents.iter().cloned().map(IntentInput::Parsed).collect();
        batch_inputs.push(IntentInput::Malformed("trailing-bad".into()));
        let init_batch_state = GateState {
            approvals: (0..k)
                .map(|j| Approval {
                    schema_version: 1,
                    approval_id: format!("appr_batch_{idx:06}_{j:06}"),
                    producer: ApprovalProducer::UserConfirmAction,
                    intent_digest: sched_intents[j].intent_digest.clone(),
                    turn_id: sched_intents[j].turn_id,
                    granted_at: "2027-01-02T06:06:48Z".into(),
                    granted_at_ms: now_ms - 1_000,
                    ttl_ms: 120_000,
                    consumed: false,
                    revoked: false,
                })
                .collect(),
            ..GateState::default()
        };
        let (bdec, bstate, bpw) = apply_guarded_batch(&policy, now_ms, &batch_inputs, &init_batch_state, &pw);
        assert_eq!(bdec, Decision::Reject(RejectReason::MalformedIntent));
        assert_eq!(bstate, init_batch_state);
        assert_eq!(bpw, pw);
    }
}

#[test]
fn prop_p6_differential_parity_rust_vs_birkin_kernel() {
    let mut rng = SplitMix64(0x9876_5432_10ab_cdef);
    let policy = GatePolicy::default();
    let now_ms = 1_798_870_020_000u64;

    for idx in 0..cases_count() {
        let age_steps = rng.gen_range(3) as u64;
        let intent = gen_intent(&mut rng, idx, now_ms - age_steps * 150_000);
        let pool_len = rng.gen_range(4);
        let mut approvals = Vec::new();
        for j in 0..pool_len {
            approvals.push(gen_approval(&mut rng, idx * 10 + j, &intent, now_ms));
        }
        let mut state = GateState {
            approvals,
            ..GateState::default()
        };
        if rng.gen_range(7) == 0 {
            state.consumed_nonces.push(intent.nonce.clone());
        }
        if rng.gen_range(7) == 0 {
            state.revoked_digests.push(intent.intent_digest.clone());
        }
        let input = match rng.gen_range(8) {
            0 => IntentInput::Missing,
            1 => IntentInput::Malformed("bad".into()),
            _ => IntentInput::Parsed(intent.clone()),
        };

        let (rust_dec, rust_next) = decide(&policy, now_ms, &input, &state);
        let kernel = eval_kernel_approval_admit(&policy, now_ms, &input, &state)
            .expect("birkin-kernel approval_admit must succeed");

        match rust_dec {
            Decision::Admit => {
                assert!(kernel.verdict.admitted, "case {idx}: rust admitted, kernel rejected {:?}", kernel.reason);
                assert_eq!(kernel.decision, "admit");
                assert_eq!(kernel.reason, None);
            }
            Decision::Reject(r) => {
                assert!(!kernel.verdict.admitted, "case {idx}: rust rejected {r:?}, kernel admitted");
                assert_eq!(kernel.decision, "reject");
                assert_eq!(kernel.reason.as_deref(), Some(r.as_str()));
            }
        }
        assert_eq!(kernel.next_state.approvals.len(), rust_next.approvals.len());
        for (ka, ra) in kernel.next_state.approvals.iter().zip(rust_next.approvals.iter()) {
            assert_eq!(ka.approval_id, ra.approval_id);
            assert_eq!(ka.consumed, ra.consumed);
            assert_eq!(ka.revoked, ra.revoked);
        }
        assert_eq!(kernel.next_state.consumed_approval_ids, rust_next.consumed_approval_ids);
        assert_eq!(kernel.next_state.consumed_nonces, rust_next.consumed_nonces);

        if idx % 5 == 0 {
            let batch_inputs = vec![input.clone(), IntentInput::Parsed(intent)];
            let (rb_dec, rb_next) = decide_batch(&policy, now_ms, &batch_inputs, &state);
            let kb = eval_kernel_approval_batch_admit(&policy, now_ms, &batch_inputs, &state)
                .expect("birkin-kernel batch approval_admit must succeed");
            match rb_dec {
                Decision::Admit => assert!(kb.verdict.admitted),
                Decision::Reject(r) => assert_eq!(kb.reason.as_deref(), Some(r.as_str())),
            }
            assert_eq!(kb.next_state.consumed_approval_ids, rb_next.consumed_approval_ids);
            assert_eq!(kb.next_state.consumed_nonces, rb_next.consumed_nonces);
        }
    }
}
