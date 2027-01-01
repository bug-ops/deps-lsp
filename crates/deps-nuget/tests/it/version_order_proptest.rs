//! Order laws of the NuGet version comparator on generated triples (#2612 Phase 0).

use std::cmp::Ordering;

use deps_nuget::version::{compare_versions, try_compare_versions};
use proptest::prelude::*;
use proptest::string::string_regex;

const NUMBER: &str = "(0|00|1|01|2|10|007|18446744073709551615|18446744073709551616|x|é|)";
const LABEL: &str = "(0|00|1|01|2|10|18446744073709551616|é|β|\
    (?i:alpha|beta|preview|rc|a|b)([0-9]{1,2})?|)";

#[expect(clippy::unwrap_used, reason = "the patterns are literals in this file")]
fn version() -> impl Strategy<Value = String> {
    let shaped =
        format!("{NUMBER}(\\.{NUMBER}){{0,4}}(-{LABEL}([.\\-_]{LABEL}){{0,3}})?(\\+{LABEL})?");
    let soup = format!("{LABEL}([.\\-_+]?{LABEL}){{0,4}}");
    prop_oneof![
        8 => string_regex(&shaped).unwrap(),
        2 => string_regex(&soup).unwrap(),
        1 => any::<String>(),
    ]
}

/// Three versions, often behind a shared prefix so that late positions decide.
#[expect(clippy::unwrap_used, reason = "the patterns are literals in this file")]
fn triple() -> impl Strategy<Value = [String; 3]> {
    let prefix = string_regex(&format!("({NUMBER}(\\.{NUMBER}){{0,3}}[.\\-])?")).unwrap();
    (prefix, proptest::array::uniform3(version()))
        .prop_map(|(prefix, tails)| tails.map(|tail| format!("{prefix}{tail}")))
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: ProptestConfig::default().cases.max(4096),
        ..ProptestConfig::default()
    })]

    #[test]
    fn compare_versions_is_a_total_preorder(versions in triple()) {
        for a in &versions {
            prop_assert_eq!(compare_versions(a, a), Ordering::Equal, "reflexivity: {:?}", a);
            for b in &versions {
                let ab = compare_versions(a, b);
                prop_assert_eq!(
                    ab,
                    compare_versions(b, a).reverse(),
                    "antisymmetry: {:?} {:?}", a, b
                );
                for c in &versions {
                    let bc = compare_versions(b, c);
                    let ac = compare_versions(a, c);
                    if ab.is_le() && bc.is_le() {
                        prop_assert!(ac.is_le(), "transitivity: {:?} {:?} {:?}", a, b, c);
                    }
                    if ab.is_eq() {
                        prop_assert_eq!(ac, bc, "congruence: {:?} {:?} {:?}", a, b, c);
                    }
                }
            }
        }
    }

    #[test]
    fn try_compare_versions_never_contradicts_compare_versions(versions in triple()) {
        for a in &versions {
            for b in &versions {
                if let Some(ordering) = try_compare_versions(a, b) {
                    prop_assert_eq!(ordering, compare_versions(a, b), "{:?} {:?}", a, b);
                }
            }
        }
    }
}
