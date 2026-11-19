//! Robustness probes for the content-only rule: a utility decides whether
//! terms are live only from published content. Each test prints one ROW
//! line per check and asserts the expected result.
use constitutive_action::v1::DecisionKind::{Permitted as P, Prevented as X};
use constitutive_action::v1::{ActionIntent, DecisionKind};
use std::fs;
use std::path::{Path, PathBuf};
use tgc_demo::{
    identity::{Participant, Proof},
    protocol::*,
    scenario::*,
};

const CTX: &str = "activity:demonstration";

fn fresh(name: &str) -> PathBuf {
    let r = std::env::temp_dir().join(format!("content-rule-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(&r).unwrap();
    r
}
fn utility_a(root: &Path, f: &Fixture) -> Field {
    let mut a = f.field(&root.join("a"), Topology::Constitutive).unwrap();
    constitute(&mut a, f).unwrap();
    a
}
fn utility_b(root: &Path, name: &str, f: &Fixture, published: Discovery) -> Field {
    Field::peer(
        &root.join(name),
        Topology::Constitutive,
        published,
        f.leads.clone(),
        f.counterparty.seat(CTX),
        RecipientPolicy::Honour,
    )
    .unwrap()
}
/// A governance act signed by `actor`, endorsed by `signers`.
fn signed(
    f: &Fixture,
    id: &str,
    ch: Change,
    actor: &Participant,
    signers: &[&Participant],
) -> (ActionIntent, Proof, Vec<Endorsement>) {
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
fn submit_gov(
    field: &mut Field,
    f: &Fixture,
    g: &(ActionIntent, Proof, Vec<Endorsement>),
) -> DecisionKind {
    field
        .govern(
            &Scene::new("content-rule", "gov"),
            &f.issuers,
            &g.0,
            &g.1,
            &g.2,
            20,
        )
        .unwrap()
}
#[allow(clippy::too_many_arguments)]
fn act(
    field: &mut Field,
    f: &Fixture,
    id: &str,
    who: &Participant,
    route: Route,
    path: &Commitment,
    amount: i64,
    tick: u64,
) -> DecisionKind {
    let i = instruction(
        id,
        who,
        path,
        route,
        &facts("venue-A", amount),
        f.issuers.epoch(),
    );
    field
        .execute(&Scene::new("content-rule", id), &f.issuers, &i, tick)
        .unwrap()
}
fn row(test: &str, check: &str, got: DecisionKind, want: DecisionKind) {
    println!(
        "ROW|{test}|{check}|got {got:?}|want {want:?}|{}",
        if got == want { "ok" } else { "MISMATCH" }
    );
    assert_eq!(got, want, "{test}: {check}");
}
fn amended(f: &Fixture, max: i64, window: [u64; 2]) -> Commitment {
    let mut q = f.path.clone();
    q.parent_ref = Some(f.path.reference());
    q.scope = scope(max);
    q.window = window;
    q
}
fn without_withdrawals(mut d: Discovery) -> Discovery {
    d.governance.retain(|_, r| {
        !serde_json::from_slice::<Change>(&r.action.effect.canonical_payload)
            .map(|c| c.verb == "withdraw")
            .unwrap_or(false)
    });
    d
}

// ---------- the four failures found earlier ----------

#[test]
fn t01_principal_ending_travels() {
    let (t, root, f) = ("t01 principal ends", fresh("t01"), Fixture::new().unwrap());
    let mut a = utility_a(&root, &f);
    let end = signed(
        &f,
        "end",
        change("withdraw", &f.path.reference(), None),
        &f.principal,
        &[&f.principal],
    );
    row(t, "ending accepted at A", submit_gov(&mut a, &f, &end), P);
    row(
        t,
        "A: counterparty acts",
        act(
            &mut a,
            &f,
            "a-c",
            &f.counterparty,
            Route::Composition,
            &f.path,
            500,
            20,
        ),
        X,
    );
    let mut b = utility_b(&root, "b", &f, a.discovery());
    row(
        t,
        "B: counterparty acts",
        act(
            &mut b,
            &f,
            "b-c",
            &f.counterparty,
            Route::Composition,
            &f.path,
            500,
            20,
        ),
        X,
    );
    row(
        t,
        "B: principal acts",
        act(
            &mut b,
            &f,
            "b-p",
            &f.principal,
            Route::Composition,
            &f.path,
            500,
            20,
        ),
        X,
    );
    row(
        t,
        "B: agent acts",
        act(
            &mut b,
            &f,
            "b-g",
            &f.agent,
            Route::Ordinary,
            &f.path,
            500,
            20,
        ),
        X,
    );
}

#[test]
fn t02_counterparty_ending_travels() {
    let (t, root, f) = (
        "t02 counterparty ends",
        fresh("t02"),
        Fixture::new().unwrap(),
    );
    let mut a = utility_a(&root, &f);
    let end = signed(
        &f,
        "end",
        change("withdraw", &f.path.reference(), None),
        &f.counterparty,
        &[&f.counterparty],
    );
    row(t, "ending accepted at A", submit_gov(&mut a, &f, &end), P);
    row(
        t,
        "A: principal acts",
        act(
            &mut a,
            &f,
            "a-p",
            &f.principal,
            Route::Composition,
            &f.path,
            500,
            20,
        ),
        X,
    );
    let mut b = utility_b(&root, "b", &f, a.discovery());
    row(
        t,
        "B: principal acts",
        act(
            &mut b,
            &f,
            "b-p",
            &f.principal,
            Route::Composition,
            &f.path,
            500,
            20,
        ),
        X,
    );
}

#[test]
fn t03_agreed_cut_travels() {
    let (t, root, f) = ("t03 agreed cut", fresh("t03"), Fixture::new().unwrap());
    let mut a = utility_a(&root, &f);
    let q = amended(&f, 600, [0, 100]);
    let cut = signed(
        &f,
        "cut",
        change("amend", &f.path.reference(), Some(q.clone())),
        &f.principal,
        &[&f.principal, &f.counterparty],
    );
    row(t, "cut accepted at A", submit_gov(&mut a, &f, &cut), P);
    row(
        t,
        "A: 650 under old",
        act(
            &mut a,
            &f,
            "a-old",
            &f.counterparty,
            Route::Composition,
            &f.path,
            650,
            20,
        ),
        X,
    );
    row(
        t,
        "A: 550 under new",
        act(
            &mut a,
            &f,
            "a-new",
            &f.counterparty,
            Route::Composition,
            &q,
            550,
            20,
        ),
        P,
    );
    let mut b = utility_b(&root, "b", &f, a.discovery());
    row(
        t,
        "B: 650 under old",
        act(
            &mut b,
            &f,
            "b-old",
            &f.counterparty,
            Route::Composition,
            &f.path,
            650,
            20,
        ),
        X,
    );
    row(
        t,
        "B: 650 under new",
        act(
            &mut b,
            &f,
            "b-new-over",
            &f.counterparty,
            Route::Composition,
            &q,
            650,
            20,
        ),
        X,
    );
    row(
        t,
        "B: 550 under new",
        act(
            &mut b,
            &f,
            "b-new",
            &f.counterparty,
            Route::Composition,
            &q,
            550,
            20,
        ),
        P,
    );
}

#[test]
fn t04_agent_travels() {
    let (t, root, f) = ("t04 agent", fresh("t04"), Fixture::new().unwrap());
    let a = utility_a(&root, &f);
    let mut b = utility_b(&root, "b", &f, a.discovery());
    row(
        t,
        "B: agent acts, nothing ended",
        act(
            &mut b,
            &f,
            "b-g",
            &f.agent,
            Route::Ordinary,
            &f.path,
            500,
            20,
        ),
        P,
    );
}

#[test]
fn t05_replay_is_still_a_limit() {
    let (t, root, f) = ("t05 replay", fresh("t05"), Fixture::new().unwrap());
    let mut a = utility_a(&root, &f);
    let i = instruction(
        "same",
        &f.counterparty,
        &f.path,
        Route::Composition,
        &facts("venue-A", 500),
        f.issuers.epoch(),
    );
    let s = Scene::new("content-rule", "replay");
    row(
        t,
        "A: first send",
        a.execute(&s, &f.issuers, &i, 20).unwrap(),
        P,
    );
    let mut b = utility_b(&root, "b", &f, a.discovery());
    let before = b.host().occurrences().unwrap();
    row(
        t,
        "B: same act again",
        b.execute(&s, &f.issuers, &i, 20).unwrap(),
        P,
    );
    let extra = b.host().occurrences().unwrap() - before;
    println!("ROW|{t}|B: second effect produced|{extra} effect(s)|expected 1 (stated limit)|ok");
    assert_eq!(extra, 1);
}

// ---------- attacks on the rule ----------

#[test]
fn t06_hostile_utility_hides_ending() {
    let (t, root, f) = (
        "t06 A hides the ending",
        fresh("t06"),
        Fixture::new().unwrap(),
    );
    let mut a = utility_a(&root, &f);
    let end = signed(
        &f,
        "end",
        change("withdraw", &f.path.reference(), None),
        &f.principal,
        &[&f.principal],
    );
    submit_gov(&mut a, &f, &end);
    let hidden = without_withdrawals(a.discovery());
    let mut stale = utility_b(&root, "b-stale", &f, hidden.clone());
    row(
        t,
        "B given A's doctored copy",
        act(
            &mut stale,
            &f,
            "s",
            &f.counterparty,
            Route::Composition,
            &f.path,
            500,
            20,
        ),
        P,
    );
    let mut merged = hidden;
    merged.add_governance(&end.0, &end.2);
    let mut b = utility_b(&root, "b", &f, merged);
    row(
        t,
        "B given principal's own copy too",
        act(
            &mut b,
            &f,
            "m",
            &f.counterparty,
            Route::Composition,
            &f.path,
            500,
            20,
        ),
        X,
    );
}

#[test]
fn t07_forged_endings_are_ignored() {
    let (t, root, f) = ("t07 forged endings", fresh("t07"), Fixture::new().unwrap());
    let a = utility_a(&root, &f);
    let mut d = a.discovery();
    // The agent and the approver are not owners of the terms.
    let by_agent = signed(
        &f,
        "end-agent",
        change("withdraw", &f.path.reference(), None),
        &f.agent,
        &[&f.agent],
    );
    let by_officer = signed(
        &f,
        "end-officer",
        change("withdraw", &f.path.reference(), None),
        &f.officer,
        &[&f.officer],
    );
    d.add_governance(&by_agent.0, &by_agent.2);
    d.add_governance(&by_officer.0, &by_officer.2);
    // A real owner signature lifted from another act onto an ending.
    let accept_record = d
        .governance
        .values()
        .find(|r| {
            serde_json::from_slice::<Change>(&r.action.effect.canonical_payload)
                .is_ok_and(|c| c.verb == "accept")
        })
        .unwrap()
        .clone();
    let lifted = governance_action(
        "end-lifted",
        &f.principal,
        &change("withdraw", &f.path.reference(), None),
    );
    d.add_governance(&lifted, &accept_record.endorsements);
    // An owner's endorsement with the seat relabelled as the other owner.
    let mut relabelled = endorse(
        &f.principal,
        &lifted,
        "payoff:governance",
        f.issuers.epoch(),
    );
    relabelled.scoped_seat = f.counterparty.seat(CTX);
    d.add_governance(&lifted, &[relabelled]);
    let mut b = utility_b(&root, "b", &f, d);
    row(
        t,
        "B: terms still live",
        act(
            &mut b,
            &f,
            "c",
            &f.counterparty,
            Route::Composition,
            &f.path,
            500,
            20,
        ),
        P,
    );
}

#[test]
fn t08_one_party_cannot_cut_or_renew_alone() {
    let (t, root, mut f) = (
        "t08 unilateral variation",
        fresh("t08"),
        Fixture::new().unwrap(),
    );
    f.path.window = [0, 25];
    let mut a = utility_a(&root, &f);
    let q = amended(&f, 600, [0, 100]);
    let cut = signed(
        &f,
        "cut",
        change("amend", &f.path.reference(), Some(q.clone())),
        &f.principal,
        &[&f.principal],
    );
    let r = amended(&f, 800, [0, 1000]);
    let renew = signed(
        &f,
        "renew",
        change("amend", &f.path.reference(), Some(r.clone())),
        &f.principal,
        &[&f.principal],
    );
    row(
        t,
        "cut held at A",
        submit_gov(&mut a, &f, &cut),
        DecisionKind::DecisionRequired,
    );
    row(
        t,
        "renewal held at A",
        submit_gov(&mut a, &f, &renew),
        DecisionKind::DecisionRequired,
    );
    let mut b = utility_b(&root, "b", &f, a.discovery());
    row(
        t,
        "B: 650 under old still allowed",
        act(
            &mut b,
            &f,
            "old",
            &f.counterparty,
            Route::Composition,
            &f.path,
            650,
            20,
        ),
        P,
    );
    row(
        t,
        "B: unilateral cut not live",
        act(
            &mut b,
            &f,
            "cut",
            &f.counterparty,
            Route::Composition,
            &q,
            550,
            20,
        ),
        X,
    );
    row(
        t,
        "B: old terms lapsed at 28",
        act(
            &mut b,
            &f,
            "old28",
            &f.counterparty,
            Route::Composition,
            &f.path,
            500,
            28,
        ),
        X,
    );
    row(
        t,
        "B: unilateral renewal not live at 28",
        act(
            &mut b,
            &f,
            "ren",
            &f.counterparty,
            Route::Composition,
            &r,
            500,
            28,
        ),
        X,
    );
}

#[test]
fn t09_silence_ends_authority() {
    let (t, root, mut f) = (
        "t09 lapse and renewal",
        fresh("t09"),
        Fixture::new().unwrap(),
    );
    f.path.window = [0, 25];
    let mut a = utility_a(&root, &f);
    row(
        t,
        "A: act at 28, not renewed",
        act(
            &mut a,
            &f,
            "a-late",
            &f.counterparty,
            Route::Composition,
            &f.path,
            500,
            28,
        ),
        X,
    );
    let lapsed = utility_b(&root, "b-lapsed", &f, a.discovery());
    let mut lapsed = lapsed;
    row(
        t,
        "B: act at 28, not renewed",
        act(
            &mut lapsed,
            &f,
            "b-late",
            &f.counterparty,
            Route::Composition,
            &f.path,
            500,
            28,
        ),
        X,
    );
    let r = amended(&f, 800, [0, 1000]);
    let renew = signed(
        &f,
        "renew",
        change("amend", &f.path.reference(), Some(r.clone())),
        &f.principal,
        &[&f.principal, &f.counterparty],
    );
    row(t, "agreed renewal at A", submit_gov(&mut a, &f, &renew), P);
    let mut b = utility_b(&root, "b", &f, a.discovery());
    row(
        t,
        "B: act at 28 under renewal",
        act(
            &mut b,
            &f,
            "b-ren",
            &f.counterparty,
            Route::Composition,
            &r,
            500,
            28,
        ),
        P,
    );
    row(
        t,
        "B: agent at 28 under renewal",
        act(
            &mut b,
            &f,
            "b-ren-g",
            &f.agent,
            Route::Ordinary,
            &r,
            500,
            28,
        ),
        P,
    );
}

#[test]
fn t10_stale_utility_is_bounded_by_the_window() {
    let (t, root, mut f) = ("t10 stale utility", fresh("t10"), Fixture::new().unwrap());
    f.path.window = [0, 25];
    let mut a = utility_a(&root, &f);
    let before_end = a.discovery();
    let end = signed(
        &f,
        "end",
        change("withdraw", &f.path.reference(), None),
        &f.principal,
        &[&f.principal],
    );
    submit_gov(&mut a, &f, &end);
    let mut b = utility_b(&root, "b", &f, before_end);
    row(
        t,
        "B never saw ending: act at 22",
        act(
            &mut b,
            &f,
            "b22",
            &f.counterparty,
            Route::Composition,
            &f.path,
            500,
            22,
        ),
        P,
    );
    row(
        t,
        "B never saw ending: act at 28",
        act(
            &mut b,
            &f,
            "b28",
            &f.counterparty,
            Route::Composition,
            &f.path,
            500,
            28,
        ),
        X,
    );
}

#[test]
fn t11_consent_given_at_different_utilities_combines() {
    let (t, root, f) = ("t11 split consent", fresh("t11"), Fixture::new().unwrap());
    let mut a = utility_a(&root, &f);
    let q = amended(&f, 600, [0, 100]);
    let ch = change("amend", &f.path.reference(), Some(q.clone()));
    let by_principal = signed(&f, "cut", ch, &f.principal, &[&f.principal]);
    row(
        t,
        "principal's cut held at A",
        submit_gov(&mut a, &f, &by_principal),
        DecisionKind::DecisionRequired,
    );
    let mut d = a.discovery();
    // The counterparty endorses the same act later, somewhere else.
    let late = endorse(
        &f.counterparty,
        &by_principal.0,
        "payoff:governance",
        f.issuers.epoch(),
    );
    d.add_governance(&by_principal.0, &[late]);
    let mut b = utility_b(&root, "b", &f, d);
    row(
        t,
        "B: 650 under old",
        act(
            &mut b,
            &f,
            "old",
            &f.counterparty,
            Route::Composition,
            &f.path,
            650,
            20,
        ),
        X,
    );
    row(
        t,
        "B: 550 under new",
        act(
            &mut b,
            &f,
            "new",
            &f.counterparty,
            Route::Composition,
            &q,
            550,
            20,
        ),
        P,
    );
}

#[test]
fn t12_ended_terms_stay_ended_and_fresh_terms_work() {
    let (t, root, f) = ("t12 commit afresh", fresh("t12"), Fixture::new().unwrap());
    let mut a = utility_a(&root, &f);
    let end = signed(
        &f,
        "end",
        change("withdraw", &f.path.reference(), None),
        &f.principal,
        &[&f.principal],
    );
    submit_gov(&mut a, &f, &end);
    let again = signed(
        &f,
        "again",
        change("accept", &f.path.reference(), None),
        &f.principal,
        &[&f.principal, &f.counterparty],
    );
    submit_gov(&mut a, &f, &again);
    let mut fresh_terms = f.path.clone();
    fresh_terms.window = [0, 101];
    let both = [&f.principal, &f.counterparty];
    for (id, verb, cand) in [
        ("p2", "propose", Some(fresh_terms.clone())),
        ("a2", "accept", None),
        ("u2", "publish", None),
    ] {
        let g = signed(
            &f,
            id,
            change(verb, &fresh_terms.reference(), cand),
            &f.principal,
            &both,
        );
        submit_gov(&mut a, &f, &g);
    }
    let mut b = utility_b(&root, "b", &f, a.discovery());
    row(
        t,
        "B: ended terms, re-accepted",
        act(
            &mut b,
            &f,
            "old",
            &f.counterparty,
            Route::Composition,
            &f.path,
            500,
            20,
        ),
        X,
    );
    row(
        t,
        "B: fresh terms",
        act(
            &mut b,
            &f,
            "new",
            &f.counterparty,
            Route::Composition,
            &fresh_terms,
            500,
            20,
        ),
        P,
    );
}

#[test]
fn t13_subgroup_cannot_replace_terms_for_others() {
    let (t, root, f) = (
        "t13 subgroup variation",
        fresh("t13"),
        Fixture::new().unwrap(),
    );
    let a = utility_a(&root, &f);
    let mut d = a.discovery();
    // Principal and officer make a variation that drops the counterparty.
    let mut q = amended(&f, 100, [0, 100]);
    q.owners = vec![f.principal.seat(CTX), f.officer.seat(CTX)];
    d.commitments.insert(q.reference(), q.clone());
    let g = signed(
        &f,
        "drop",
        change("amend", &f.path.reference(), Some(q.clone())),
        &f.principal,
        &[&f.principal, &f.officer],
    );
    d.add_governance(&g.0, &g.2);
    let mut b = utility_b(&root, "b", &f, d);
    row(
        t,
        "B: original still binds counterparty",
        act(
            &mut b,
            &f,
            "orig",
            &f.counterparty,
            Route::Composition,
            &f.path,
            650,
            20,
        ),
        P,
    );
}

#[test]
fn t14_order_of_arrival_does_not_matter() {
    let (t, root, f) = ("t14 arrival order", fresh("t14"), Fixture::new().unwrap());
    let a = utility_a(&root, &f);
    let base = a.discovery();
    let q = amended(&f, 600, [0, 100]);
    let ch = change("amend", &f.path.reference(), Some(q.clone()));
    let g = signed(&f, "cut", ch, &f.principal, &[]);
    let ep = endorse(&f.principal, &g.0, "payoff:governance", f.issuers.epoch());
    let ec = endorse(
        &f.counterparty,
        &g.0,
        "payoff:governance",
        f.issuers.epoch(),
    );
    let end = signed(
        &f,
        "end-q",
        change("withdraw", &q.reference(), None),
        &f.counterparty,
        &[&f.counterparty],
    );
    let mut one = base.clone();
    one.commitments.insert(q.reference(), q.clone());
    let mut two = one.clone();
    one.add_governance(&g.0, std::slice::from_ref(&ep));
    one.add_governance(&end.0, &end.2);
    one.add_governance(&g.0, std::slice::from_ref(&ec));
    two.add_governance(&end.0, &end.2);
    two.add_governance(&g.0, &[ec]);
    two.add_governance(&g.0, &[ep]);
    let mut b1 = utility_b(&root, "b1", &f, one);
    let mut b2 = utility_b(&root, "b2", &f, two);
    for (name, b) in [("order 1", &mut b1), ("order 2", &mut b2)] {
        row(
            t,
            &format!("{name}: old terms replaced"),
            act(
                b,
                &f,
                "old",
                &f.counterparty,
                Route::Composition,
                &f.path,
                500,
                20,
            ),
            X,
        );
        row(
            t,
            &format!("{name}: new terms ended"),
            act(
                b,
                &f,
                "new",
                &f.counterparty,
                Route::Composition,
                &q,
                500,
                20,
            ),
            X,
        );
    }
}

#[test]
fn t15_stolen_key_cannot_extend_authority() {
    let (t, root) = ("t15 stolen key", fresh("t15"));
    let mut f = Fixture::new().unwrap();
    f.path.window = [0, 25];
    let mut a = utility_a(&root, &f);
    // Someone holding the principal's stolen key agrees a long renewal.
    let r = amended(&f, 800, [0, 1000]);
    let renew = signed(
        &f,
        "renew",
        change("amend", &f.path.reference(), Some(r.clone())),
        &f.principal,
        &[&f.principal, &f.counterparty],
    );
    submit_gov(&mut a, &f, &renew);
    let published = a.discovery();
    // The issuer revokes the stolen credential.
    let moderator = f.discovery.moderators[0].urn.clone();
    let stolen = renew.2[0].proof.clone();
    f.issuers.revoke(&moderator, &stolen).unwrap();
    let mut b = utility_b(&root, "b", &f, published);
    row(
        t,
        "B: renewal after revocation",
        act(
            &mut b,
            &f,
            "ren",
            &f.counterparty,
            Route::Composition,
            &r,
            500,
            28,
        ),
        X,
    );
    row(
        t,
        "B: original terms after revocation",
        act(
            &mut b,
            &f,
            "orig",
            &f.counterparty,
            Route::Composition,
            &f.path,
            500,
            20,
        ),
        X,
    );
}

#[test]
fn t16_ending_an_earlier_version_ends_its_renewal() {
    let (t, root) = ("t16 end the parent only", fresh("t16"));
    let mut f = Fixture::new().unwrap();
    f.path.window = [0, 25];
    let mut a = utility_a(&root, &f);
    let r = amended(&f, 800, [0, 1000]);
    let renew = signed(
        &f,
        "renew",
        change("amend", &f.path.reference(), Some(r.clone())),
        &f.principal,
        &[&f.principal, &f.counterparty],
    );
    submit_gov(&mut a, &f, &renew);
    let end = signed(
        &f,
        "end",
        change("withdraw", &f.path.reference(), None),
        &f.principal,
        &[&f.principal],
    );
    submit_gov(&mut a, &f, &end);
    let mut b = utility_b(&root, "b", &f, a.discovery());
    row(
        t,
        "B: renewal ended with its line",
        act(
            &mut b,
            &f,
            "ren",
            &f.counterparty,
            Route::Composition,
            &r,
            500,
            28,
        ),
        X,
    );
}

#[test]
fn t17_a_line_once_ended_cannot_be_renewed() {
    let (t, root) = ("t17 renew after ending", fresh("t17"));
    let mut f = Fixture::new().unwrap();
    f.path.window = [0, 25];
    let mut a = utility_a(&root, &f);
    let end = signed(
        &f,
        "end",
        change("withdraw", &f.path.reference(), None),
        &f.principal,
        &[&f.principal],
    );
    submit_gov(&mut a, &f, &end);
    let r = amended(&f, 800, [0, 1000]);
    let renew = signed(
        &f,
        "renew",
        change("amend", &f.path.reference(), Some(r.clone())),
        &f.principal,
        &[&f.principal, &f.counterparty],
    );
    submit_gov(&mut a, &f, &renew);
    let mut b = utility_b(&root, "b", &f, a.discovery());
    row(
        t,
        "B: renewal of an ended line",
        act(
            &mut b,
            &f,
            "ren",
            &f.counterparty,
            Route::Composition,
            &r,
            500,
            28,
        ),
        X,
    );
}
