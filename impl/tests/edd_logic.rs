//! EDD registration, update and recovery (01-discovery.md §3, §6).

use scc::cbor;
use scc::certs::{self, TrustStore};
use scc::cose::PrivateKey;
use scc::registry::{self, HeadStatement, OpBody, Operation, RegistryDocument, Sealer, Submission};
use scc::edd::{Edd, EddConfig};
use scc::credential::{StatusListToken, STATUS_INVALID, STATUS_VALID};
use scc::types::{AcceptancePolicy, Identifier, OwnerStatus};
use std::collections::BTreeMap;

/// A test RDS's seal key.
fn rds() -> Sealer {
    let key = PrivateKey::generate_ed25519();
    let cert = certs::self_signed_seal_cert(&key, "rds", "test", 10).unwrap();
    Sealer { key, chain: vec![cert] }
}

/// Seal an operation for submission (01-discovery.md §3.6).
fn sub(p: &Sealer, op: &Operation) -> Vec<u8> {
    Submission::seal(p, op, scc::util::now())
}

fn edd(p: &Sealer) -> (Edd, TrustStore) {
    let key = PrivateKey::generate_ed25519();
    let cert = certs::self_signed_seal_cert(&key, "edd", "test", 10).unwrap();
    let trust = TrustStore { edd: vec![cert.clone()], rds: p.chain.clone(), ..Default::default() };
    let cfg = EddConfig {
        base_url: "https://edd.test".into(),
        recovery_window: 3600,
        status_list_validity: 300,
        status_list_ttl: 5,
    };
    (Edd::new(cfg, Sealer { key, chain: vec![cert] }, trust.clone()), trust)
}

fn state(ukeys: &[PrivateKey], vat: &str) -> RegistryDocument {
    let mut pol = BTreeMap::new();
    pol.insert("default".to_string(), AcceptancePolicy::Any);
    pol.insert("invoices".to_string(), AcceptancePolicy::Quorum(2));
    RegistryDocument {
        update_keys: ukeys.iter().map(|k| k.public()).collect(),
        credential_keys: vec![PrivateKey::generate_ed25519().public()],
        rds: "https://rds.test/scc-rds".into(),
        identifiers: vec![Identifier { id_type: "vat".into(), value: vat.into() }],
        purpose: "general".into(),
        acceptance_policies: pol,
        status: scc::types::OwnerStatus::Active,
        successor: None,
        signed_at: 1,
    }
}

fn register(edd: &Edd, trust: &TrustStore, p: &Sealer, ukeys: &[PrivateKey], vat: &str) -> (String, Operation) {
    let op = Operation::sign(OpBody::Create(state(ukeys, vat)), &ukeys[0]);
    let req = cbor::to_vec(&registry::RegistrationRequest {
        submission: serde_bytes::ByteBuf::from(sub(p, &op)),
    })
    .unwrap();
    let resp: registry::RegistrationResponse = cbor::from_slice(&edd.register(&req).unwrap()).unwrap();
    let h = HeadStatement::parse(&resp.head).unwrap();
    h.verify(trust, scc::util::now()).unwrap();
    assert_eq!(h.body.head, op.hash());
    (resp.owner, op)
}

#[test]
fn register_update_recover() {
    let p = rds();
    let (edd, trust) = edd(&p);
    let ukeys: Vec<PrivateKey> = (0..2).map(|_| PrivateKey::generate_ed25519()).collect();
    let (owner, create) = register(&edd, &trust, &p, &ukeys, "DE1");
    // The same identifier may be bound to another digital address, with
    // another purpose (§4).
    let rot2: Vec<PrivateKey> = (0..1).map(|_| PrivateKey::generate_ed25519()).collect();
    let op2 = Operation::sign(OpBody::Create(RegistryDocument { purpose: "invoices".into(), ..state(&rot2, "DE1") }), &rot2[0]);
    let req2 = cbor::to_vec(&registry::RegistrationRequest {
        submission: serde_bytes::ByteBuf::from(sub(&p, &op2)),
    })
    .unwrap();
    let owner_inv = cbor::from_slice::<registry::RegistrationResponse>(&edd.register(&req2).unwrap()).unwrap().owner;
    assert_ne!(owner_inv, owner);
    let id1 = Identifier { id_type: "vat".into(), value: "DE1".into() };
    let lr: registry::LookupResponse = cbor::from_slice(&edd.lookup("vat", "DE1").unwrap()).unwrap();
    let found: Vec<(String, String)> =
        lr.iter().map(|e| e.check(&id1, &trust, scc::util::now()).map(|(o, d, _)| (o, d.purpose)).unwrap()).collect();
    assert_eq!(found, vec![(owner.clone(), "general".to_string()), (owner_inv.clone(), "invoices".to_string())]);
    // A second owner with another identifier.
    let ukeys2: Vec<PrivateKey> = (0..1).map(|_| PrivateKey::generate_ed25519()).collect();
    let (owner2, _) = register(&edd, &trust, &p, &ukeys2, "DE2");

    // Update signed by the lower-priority key.
    let u1 = Operation::sign(OpBody::Update { prev: create.hash(), state: state(&ukeys, "DE1") }, &ukeys[1]);
    let h = HeadStatement::parse(&edd.update(&owner, &sub(&p, &u1)).unwrap()).unwrap();
    assert_eq!(h.body.seq, 2);
    // Stale prev with the same key: refused.
    let u_stale = Operation::sign(OpBody::Update { prev: create.hash(), state: state(&ukeys, "DE1") }, &ukeys[1]);
    assert_eq!(edd.update(&owner, &sub(&p, &u_stale)).unwrap_err().status, 409);
    // Unknown signer.
    let other = PrivateKey::generate_ed25519();
    let u_bad = Operation::sign(OpBody::Update { prev: u1.hash(), state: state(&ukeys, "DE1") }, &other);
    assert_eq!(edd.update(&owner, &sub(&p, &u_bad)).unwrap_err().status, 403);
    // A submission sealed by an untrusted RDS.
    let u_seal = Operation::sign(OpBody::Update { prev: u1.hash(), state: state(&ukeys, "DE1") }, &ukeys[1]);
    let e = edd.update(&owner, &sub(&rds(), &u_seal)).unwrap_err();
    assert_eq!((e.status, e.ptype), (403, "invalid-seal"));
    // Lookup finds the owner, through its RDS-sealed head operation (§4).
    let lr: registry::LookupResponse = cbor::from_slice(&edd.lookup("vat", "DE2").unwrap()).unwrap();
    let id2 = Identifier { id_type: "vat".into(), value: "DE2".into() };
    assert_eq!(lr.len(), 1);
    assert_eq!(lr[0].check(&id2, &trust, scc::util::now()).unwrap().0, owner2);
    assert!(lr[0].check(&id1, &trust, scc::util::now()).is_err());
    // Recovery with the higher-priority key overrides u1.
    let r = Operation::sign(OpBody::Update { prev: create.hash(), state: state(&ukeys, "DE1") }, &ukeys[0]);
    let h = HeadStatement::parse(&edd.update(&owner, &sub(&p, &r)).unwrap()).unwrap();
    assert_eq!(h.body.head, r.hash());
    assert_eq!(h.body.seq, 2);
    let log: Vec<registry::LogEntry> = cbor::from_slice(&edd.log(&owner, None).unwrap()).unwrap();
    assert_eq!(log.len(), 3);
    assert!(log[1].overridden);
    let audited = registry::audit_log(&owner, &log, &trust).unwrap();
    assert_eq!(audited.len(), 3);
    let r_doc = r.body.document().clone();
    let with_status = |s: OwnerStatus| RegistryDocument { status: s, ..r_doc.clone() };

    // The owner's RDS suspends the owner with a status operation (§3.1).
    let s1 = Operation::seal(OpBody::Status { prev: r.hash(), state: with_status(OwnerStatus::Suspended) }, &p);
    let h_r = HeadStatement::parse(&edd.head(&owner).unwrap()).unwrap();
    let h_s1 = HeadStatement::parse(&edd.update(&owner, &sub(&p, &s1)).unwrap()).unwrap();
    // The status list now shows the old head statement replaced (§5.3).
    let sl = StatusListToken::parse(&edd.status_list()).unwrap();
    sl.verify_edd(&trust, scc::util::now()).unwrap();
    assert_eq!(sl.status(h_r.body.status_list.idx).unwrap(), STATUS_INVALID);
    assert_eq!(sl.status(h_s1.body.status_list.idx).unwrap(), STATUS_VALID);
    h_s1.check_current(&sl, &trust, scc::util::now()).unwrap();
    assert!(h_r.check_current(&sl, &trust, scc::util::now()).is_err());
    // A status operation may not change anything but the status...
    let mut other_doc = with_status(OwnerStatus::Active);
    other_doc.rds = "https://elsewhere.test/scc-rds".into();
    let s_bad = Operation::seal(OpBody::Status { prev: s1.hash(), state: other_doc }, &p);
    assert_eq!(edd.update(&owner, &sub(&p, &s_bad)).unwrap_err().ptype, "invalid-status-change");
    // ...nor set a status reserved to the owner.
    let s_merge = Operation::seal(
        OpBody::Status { prev: s1.hash(), state: RegistryDocument { successor: Some(owner.clone()), ..with_status(OwnerStatus::Merged) } },
        &p,
    );
    assert_eq!(edd.update(&owner, &sub(&p, &s_merge)).unwrap_err().ptype, "invalid-status-change");
    // An update operation cannot lift the suspension, nor can a status
    // operation be signed with an update key.
    let u_lift = Operation::sign(OpBody::Update { prev: s1.hash(), state: with_status(OwnerStatus::Active) }, &ukeys[0]);
    assert_eq!(edd.update(&owner, &sub(&p, &u_lift)).unwrap_err().ptype, "invalid-status-change");
    let s_key = Operation::sign(OpBody::Status { prev: s1.hash(), state: with_status(OwnerStatus::Active) }, &ukeys[0]);
    assert_eq!(edd.update(&owner, &sub(&p, &s_key)).unwrap_err().status, 403);
    // A status operation cannot be overridden by recovery.
    let u_rec = Operation::sign(OpBody::Update { prev: r.hash(), state: with_status(OwnerStatus::Active) }, &ukeys[0]);
    assert_eq!(edd.update(&owner, &sub(&p, &u_rec)).unwrap_err().status, 409);
    // The RDS reinstates the owner, who then closes the digital address.
    let s2 = Operation::seal(OpBody::Status { prev: s1.hash(), state: with_status(OwnerStatus::Active) }, &p);
    edd.update(&owner, &sub(&p, &s2)).unwrap();
    let d = Operation::sign(OpBody::Update { prev: s2.hash(), state: with_status(OwnerStatus::Closed) }, &ukeys[0]);
    edd.update(&owner, &sub(&p, &d)).unwrap();
    let u_after = Operation::sign(OpBody::Update { prev: d.hash(), state: with_status(OwnerStatus::Closed) }, &ukeys[0]);
    assert_eq!(edd.update(&owner, &sub(&p, &u_after)).unwrap_err().status, 410);
    // The whole log audits.
    let log: Vec<registry::LogEntry> = cbor::from_slice(&edd.log(&owner, None).unwrap()).unwrap();
    assert_eq!(registry::audit_log(&owner, &log, &trust).unwrap().len(), 6);
    // Closing released the identifier (§4): only the other digital address
    // is left. Resolution still works.
    let lr: registry::LookupResponse = cbor::from_slice(&edd.lookup("vat", "DE1").unwrap()).unwrap();
    assert_eq!(lr.len(), 1);
    assert_eq!(lr[0].check(&id1, &trust, scc::util::now()).unwrap().0, owner_inv);
    let resp: registry::ResolutionResponse = cbor::from_slice(&edd.resolve(&owner).unwrap()).unwrap();
    assert_eq!(Operation::parse(&resp.operation).unwrap().hash(), d.hash());
}

#[test]
fn owner_reads_its_own_records() {
    let p = rds();
    let (edd, trust) = edd(&p);
    let ukeys: Vec<PrivateKey> = (0..2).map(|_| PrivateKey::generate_ed25519()).collect();
    let (owner, _) = register(&edd, &trust, &p, &ukeys, "DE7");
    let ukeys2: Vec<PrivateKey> = (0..1).map(|_| PrivateKey::generate_ed25519()).collect();
    let (other, _) = register(&edd, &trust, &p, &ukeys2, "DE8");
    let t = scc::util::now();
    let path = format!("/{owner}/log");
    // Any update key of the owner may read its own log (01 §6.7).
    let tok = registry::owner_read_token(&owner, &path, &ukeys[1], t);
    edd.check_owner_read(&tok, &owner, &path).unwrap();
    // ...but not another path, another owner's records, or with a stale
    // token or a key that is not in the log.
    assert_eq!(edd.check_owner_read(&tok, &owner, &format!("/{owner}/head")).unwrap_err().status, 403);
    let tok_other = registry::owner_read_token(&owner, &format!("/{other}/log"), &ukeys[1], t);
    assert_eq!(edd.check_owner_read(&tok_other, &other, &format!("/{other}/log")).unwrap_err().status, 403);
    let stale = registry::owner_read_token(&owner, &path, &ukeys[1], t - registry::OWNER_READ_LIFETIME - 10);
    assert_eq!(edd.check_owner_read(&stale, &owner, &path).unwrap_err().status, 403);
    let foreign = registry::owner_read_token(&owner, &path, &ukeys2[0], t);
    assert_eq!(edd.check_owner_read(&foreign, &owner, &path).unwrap_err().status, 403);
}
