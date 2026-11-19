//! Terms that name their utility move only by a variation every party
//! signs. The move states which acts already executed, so the new utility
//! will not repeat them, and an ended line cannot be moved back to life.
use constitutive_action::v1::DecisionKind::{
    DecisionRequired as Held, Permitted as P, Prevented as X,
};
use constitutive_action::v1::{ActionIntent, DecisionKind};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use tgc_demo::{
    Result, audit,
    identity::{Participant, Proof},
    protocol::*,
    rules::*,
    scenario::*,
};

type Signed = (ActionIntent, Proof, Vec<Endorsement>);

fn fresh(name: &str) -> PathBuf {
    let r = std::env::temp_dir().join(format!("agreed-move-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(&r).unwrap();
    r
}
fn utility(id: &str, class: &str) -> Facts {
    Facts::from([
        ("utility".to_string(), json!(id)),
        ("class".to_string(), json!(class)),
    ])
}
fn named(ids: &[&str]) -> Predicate {
    Predicate::OneOf {
        field: "utility".into(),
        values: ids.iter().map(|i| json!(i)).collect(),
    }
}
/// A fixture whose terms name utility A.
fn fixture() -> Fixture {
    let mut f = Fixture::new().unwrap();
    f.path.utilities = Some(named(&["a"]));
    f
}
fn utility_a(root: &Path, f: &Fixture) -> Field {
    let mut a = f
        .field(&root.join("a"), Topology::Constitutive)
        .unwrap()
        .with_utility(utility("a", "settlement-v1"))
        .unwrap();
    constitute(&mut a, f).unwrap();
    a
}
fn utility_b(root: &Path, f: &Fixture, published: Discovery, facts: Facts) -> Field {
    Field::peer(
        &root.join(format!("b-{}", facts["utility"].as_str().unwrap())),
        Topology::Constitutive,
        published,
        f.leads.clone(),
        f.counterparty.seat(&f.path.context),
        RecipientPolicy::Honour,
    )
    .unwrap()
    .with_utility(facts)
    .unwrap()
}
fn moved(from: &Commitment, to: Predicate) -> Commitment {
    let mut next = from.clone();
    next.parent_ref = Some(from.reference());
    next.utilities = Some(to);
    next
}
fn signed(
    f: &Fixture,
    id: &str,
    ch: Change,
    actor: &Participant,
    signers: &[&Participant],
) -> Signed {
    let action = governance_action(id, actor, &ch);
    let proof = actor.prove(
        id,
        &action.fingerprint(),
        "payoff:governance",
        f.issuers.epoch(),
    );
    let e = signers
        .iter()
        .map(|p| endorse(p, &action, "payoff:governance", f.issuers.epoch()))
        .collect();
    (action, proof, e)
}
fn submit(field: &mut Field, f: &Fixture, g: &Signed) -> Result<DecisionKind> {
    field.govern(
        &Scene::new("agreed-move", "gov"),
        &f.issuers,
        &g.0,
        &g.1,
        &g.2,
        20,
    )
}
fn move_change(from: &Commitment, next: &Commitment, settled: &[&Instruction]) -> Change {
    let mut ch = change("amend", &from.reference(), Some(next.clone()));
    ch.settled = settled
        .iter()
        .map(|i| i.intent.proposal_id.clone())
        .collect();
    ch
}
fn own(f: &Fixture, id: &str, path: &Commitment, amount: i64) -> Instruction {
    instruction(
        id,
        &f.counterparty,
        path,
        Route::Composition,
        &facts("venue-A", amount),
        f.issuers.epoch(),
    )
}
fn delegated(f: &Fixture, id: &str, path: &Commitment, amount: i64) -> Instruction {
    instruction(
        id,
        &f.agent,
        path,
        Route::Ordinary,
        &facts("venue-A", amount),
        f.issuers.epoch(),
    )
}
fn run(field: &mut Field, f: &Fixture, i: &Instruction) -> (DecisionKind, usize) {
    let before = field.host().occurrences().unwrap();
    let d = field
        .execute(&Scene::new("agreed-move", "act"), &f.issuers, i, 20)
        .unwrap();
    (d, field.host().occurrences().unwrap() - before)
}

#[test]
fn m1_terms_naming_a_are_not_enforced_elsewhere_without_a_move() {
    let (root, f) = (fresh("m1"), fixture());
    let mut a = utility_a(&root, &f);
    assert_eq!(run(&mut a, &f, &own(&f, "at-a", &f.path, 500)).0, P);
    let mut b = utility_b(&root, &f, a.discovery(), utility("b", "settlement-v1"));
    assert_eq!(run(&mut b, &f, &own(&f, "at-b", &f.path, 500)), (X, 0));
    assert_eq!(
        run(&mut b, &f, &delegated(&f, "agent-at-b", &f.path, 500)),
        (X, 0)
    );
}

#[test]
fn m2_a_move_signed_by_one_party_is_held_and_not_live() {
    let (root, f) = (fresh("m2"), fixture());
    let mut a = utility_a(&root, &f);
    let next = moved(&f.path, named(&["b"]));
    let g = signed(
        &f,
        "move",
        move_change(&f.path, &next, &[]),
        &f.principal,
        &[&f.principal],
    );
    assert_eq!(submit(&mut a, &f, &g).unwrap(), Held);
    assert_eq!(run(&mut a, &f, &own(&f, "a-still", &f.path, 500)).0, P);
    let mut b = utility_b(&root, &f, a.discovery(), utility("b", "settlement-v1"));
    assert_eq!(run(&mut b, &f, &own(&f, "b-next", &next, 500)), (X, 0));
    assert_eq!(run(&mut b, &f, &own(&f, "b-old", &f.path, 500)), (X, 0));
}

#[test]
fn m3_an_agreed_move_carries_the_terms_and_the_delegation_and_ends_a() {
    let (root, f) = (fresh("m3"), fixture());
    let mut a = utility_a(&root, &f);
    let done = own(&f, "executed-at-a", &f.path, 500);
    assert_eq!(run(&mut a, &f, &done), (P, 1));
    let next = moved(&f.path, named(&["b"]));
    let g = signed(
        &f,
        "move",
        move_change(&f.path, &next, &[&done]),
        &f.principal,
        &[&f.principal, &f.counterparty],
    );
    assert_eq!(submit(&mut a, &f, &g).unwrap(), P);
    // A is no longer a utility for either version.
    assert_eq!(run(&mut a, &f, &own(&f, "a-old", &f.path, 500)), (X, 0));
    assert_eq!(run(&mut a, &f, &own(&f, "a-next", &next, 500)), (X, 0));
    let mut b = utility_b(&root, &f, a.discovery(), utility("b", "settlement-v1"));
    assert_eq!(run(&mut b, &f, &own(&f, "b-own", &next, 500)), (P, 1));
    assert_eq!(
        run(&mut b, &f, &delegated(&f, "b-agent", &next, 500)),
        (P, 1)
    );
    assert_eq!(run(&mut b, &f, &own(&f, "b-old", &f.path, 500)), (X, 0));
    // The act executed at A is not repeated at B. Re-issued under the
    // moved terms, the move lists it as executed (control: m6b).
    assert_eq!(
        run(&mut b, &f, &own(&f, "executed-at-a", &next, 500)),
        (X, 0)
    );
    // A utility the move does not name is not served.
    let mut c = utility_b(&root, &f, a.discovery(), utility("c", "settlement-v1"));
    assert_eq!(run(&mut c, &f, &own(&f, "c-own", &next, 500)), (X, 0));
    // Every utility's record passes the independent audit.
    for field in [&a, &b, &c] {
        audit::verify_transcript(&field.host().state().unwrap().events).unwrap();
    }
}

#[test]
fn m4_a_move_that_omits_an_executed_act_is_refused_by_the_utility_left() {
    let (root, f) = (fresh("m4"), fixture());
    let mut a = utility_a(&root, &f);
    assert_eq!(
        run(&mut a, &f, &own(&f, "executed-at-a", &f.path, 500)).0,
        P
    );
    let next = moved(&f.path, named(&["b"]));
    let g = signed(
        &f,
        "move",
        move_change(&f.path, &next, &[]),
        &f.principal,
        &[&f.principal, &f.counterparty],
    );
    // The refusal is a recorded decision, and the terms stay at A.
    assert_eq!(submit(&mut a, &f, &g).unwrap(), X);
    assert_eq!(run(&mut a, &f, &own(&f, "a-still", &f.path, 500)).0, P);
    audit::verify_transcript(&a.host().state().unwrap().events).unwrap();
    // A cannot veto it: both parties signed the move, and they can present
    // it to B. Its completeness rests on their signatures, and A's record
    // shows that the statement was disputed.
    let mut held = a.discovery();
    held.add_governance(&g.0, &g.2);
    let mut b = utility_b(&root, &f, held, utility("b", "settlement-v1"));
    assert_eq!(run(&mut b, &f, &own(&f, "b-own", &next, 500)), (P, 1));
}

#[test]
fn m5_an_ended_line_cannot_be_moved_back_to_life() {
    let (root, f) = (fresh("m5"), fixture());
    let mut a = utility_a(&root, &f);
    let end = signed(
        &f,
        "end",
        change("withdraw", &f.path.reference(), None),
        &f.principal,
        &[&f.principal],
    );
    assert_eq!(submit(&mut a, &f, &end).unwrap(), P);
    // Even with both signatures on a move, the line stays ended.
    let next = moved(&f.path, named(&["b"]));
    let mut published = a.discovery();
    let g = signed(
        &f,
        "move",
        move_change(&f.path, &next, &[]),
        &f.counterparty,
        &[&f.principal, &f.counterparty],
    );
    published.add_governance(&g.0, &g.2);
    let mut b = utility_b(&root, &f, published, utility("b", "settlement-v1"));
    assert_eq!(run(&mut b, &f, &own(&f, "b-own", &next, 500)), (X, 0));
    assert_eq!(
        run(&mut b, &f, &delegated(&f, "b-agent", &next, 500)),
        (X, 0)
    );
}

#[test]
fn m6_parties_move_from_their_own_records_after_a_is_gone() {
    let (root, f) = (fresh("m6"), fixture());
    let mut a = utility_a(&root, &f);
    let done = own(&f, "executed-at-a", &f.path, 500);
    assert_eq!(run(&mut a, &f, &done).0, P);
    // The parties keep the published content; then A disappears.
    let mut held = a.discovery();
    drop(a);
    fs::remove_dir_all(root.join("a")).unwrap();
    let next = moved(&f.path, named(&["b"]));
    let g = signed(
        &f,
        "move",
        move_change(&f.path, &next, &[&done]),
        &f.principal,
        &[&f.principal, &f.counterparty],
    );
    held.add_governance(&g.0, &g.2);
    let mut b = utility_b(&root, &f, held, utility("b", "settlement-v1"));
    assert_eq!(run(&mut b, &f, &own(&f, "b-own", &next, 500)), (P, 1));
    assert_eq!(
        run(&mut b, &f, &delegated(&f, "b-agent", &next, 500)),
        (P, 1)
    );
    // Re-sent exactly as it was, it cites terms that name A.
    assert_eq!(run(&mut b, &f, &done), (X, 0));
}

#[test]
fn m6b_without_the_executed_list_a_reissued_act_would_repeat() {
    // Control for m3 and m6: the same move with nothing listed lets the
    // re-issued act through, so the list is what stops the repeat.
    let (root, f) = (fresh("m6b"), fixture());
    let mut a = utility_a(&root, &f);
    assert_eq!(
        run(&mut a, &f, &own(&f, "executed-at-a", &f.path, 500)).0,
        P
    );
    let mut held = a.discovery();
    drop(a);
    fs::remove_dir_all(root.join("a")).unwrap();
    let next = moved(&f.path, named(&["b"]));
    let g = signed(
        &f,
        "move",
        move_change(&f.path, &next, &[]),
        &f.principal,
        &[&f.principal, &f.counterparty],
    );
    held.add_governance(&g.0, &g.2);
    let mut b = utility_b(&root, &f, held, utility("b", "settlement-v1"));
    assert_eq!(
        run(&mut b, &f, &own(&f, "executed-at-a", &next, 500)),
        (P, 1)
    );
}

#[test]
fn m7_terms_can_name_a_class_of_utilities() {
    let (root, mut f) = (fresh("m7"), Fixture::new().unwrap());
    f.path.utilities = Some(Predicate::Equal {
        field: "class".into(),
        value: json!("settlement-v1"),
    });
    let mut a = utility_a(&root, &f);
    assert_eq!(run(&mut a, &f, &own(&f, "at-a", &f.path, 500)).0, P);
    let mut b = utility_b(&root, &f, a.discovery(), utility("b", "settlement-v1"));
    assert_eq!(run(&mut b, &f, &own(&f, "at-b", &f.path, 500)), (P, 1));
    let mut c = utility_b(&root, &f, a.discovery(), utility("c", "other-class"));
    assert_eq!(run(&mut c, &f, &own(&f, "at-c", &f.path, 500)), (X, 0));
    // Stated limit: utilities in a class are live at once, so each keeps
    // its own act history and an act re-sent to another member repeats.
    assert_eq!(run(&mut b, &f, &own(&f, "at-a", &f.path, 500)), (P, 1));
}
