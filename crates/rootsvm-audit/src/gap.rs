//! Gap classification between Lean Client receipts and the deployed program.

use crate::lean::{Receipt, Subject};
use serde::Serialize;

/// How far the receipts attributed to a program reach toward the deployed bytecode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum GapClass {
    /// No Lean Client receipts are attributed to this program address.
    None,
    /// Receipts prove a model of the program, or carry an unmodelled gap to the deployed ELF.
    ModelOnly,
    /// Receipts are bound to source without bytecode equivalence.
    SourceLevel,
    /// The on-chain ELF hash is bound to an accepted bytecode proof with no unmodelled gaps.
    BytecodeEquivalent,
}

impl GapClass {
    pub fn label(self) -> &'static str {
        match self {
            GapClass::None => "None",
            GapClass::ModelOnly => "ModelOnly",
            GapClass::SourceLevel => "SourceLevel",
            GapClass::BytecodeEquivalent => "BytecodeEquivalent",
        }
    }
}

/// Classification result with the reasons behind it.
#[derive(Debug, Clone, Serialize)]
pub struct GapAssessment {
    pub class: GapClass,
    pub reasons: Vec<String>,
}

fn short(r: &Receipt) -> String {
    let id = if r.id.is_empty() {
        r.statement_hash.clone().unwrap_or_default()
    } else {
        r.id.clone()
    };
    id.chars().take(12).collect()
}

/// Classifies the receipts attributed to one program.
///
/// Only accepted receipts count. A receipt reaches `BytecodeEquivalent` only when its
/// subject is bytecode, its `build_hash` equals the padded or stripped on-chain SHA-256,
/// and it carries no `UNMODELLED_SYSCALL` flag. A bytecode receipt that fails either
/// condition is treated as an unproved gap to the ELF. `UNMODELLED_SYSCALL` on any
/// counted receipt keeps the program at `ModelOnly`.
pub fn classify(receipts: &[Receipt]) -> GapAssessment {
    let counted: Vec<&Receipt> = receipts.iter().filter(|r| r.accepted).collect();
    let mut reasons = Vec::new();
    if counted.is_empty() {
        if receipts.is_empty() {
            reasons.push("no Lean Client receipts are attributed to this program address".into());
        } else {
            reasons.push(format!(
                "{} receipt(s) attributed to this program address, none accepted",
                receipts.len()
            ));
        }
        return GapAssessment {
            class: GapClass::None,
            reasons,
        };
    }

    let unmodelled: Vec<&&Receipt> = counted.iter().filter(|r| r.unmodelled_syscall).collect();
    let bytecode_bound: Vec<&&Receipt> = counted
        .iter()
        .filter(|r| {
            r.subject == Subject::Bytecode
                && r.build_binding.matches_chain()
                && !r.unmodelled_syscall
        })
        .collect();
    let bytecode_unbound: Vec<&&Receipt> = counted
        .iter()
        .filter(|r| {
            r.subject == Subject::Bytecode
                && !(r.build_binding.matches_chain() && !r.unmodelled_syscall)
        })
        .collect();
    let source: Vec<&&Receipt> = counted
        .iter()
        .filter(|r| r.subject == Subject::Source)
        .collect();

    let subjects =
        |list: &[&&Receipt]| list.iter().map(|r| short(r)).collect::<Vec<_>>().join(", ");

    if !bytecode_bound.is_empty() && unmodelled.is_empty() {
        reasons.push(format!(
            "{} accepted bytecode receipt(s) bound to the on-chain ELF hash with no unmodelled flags: {}",
            bytecode_bound.len(),
            subjects(&bytecode_bound)
        ));
        return GapAssessment {
            class: GapClass::BytecodeEquivalent,
            reasons,
        };
    }

    if !source.is_empty() && unmodelled.is_empty() {
        reasons.push(format!(
            "{} accepted source-level receipt(s) without bytecode equivalence: {}",
            source.len(),
            subjects(&source)
        ));
        return GapAssessment {
            class: GapClass::SourceLevel,
            reasons,
        };
    }

    reasons.push(format!(
        "{} accepted receipt(s) attributed to this program address",
        counted.len()
    ));
    let model = counted
        .iter()
        .filter(|r| matches!(r.subject, Subject::Model | Subject::Unspecified))
        .count();
    if model > 0 {
        reasons.push(format!(
            "{model} receipt(s) prove a model of the program rather than its source or bytecode"
        ));
    }
    if !bytecode_unbound.is_empty() {
        reasons.push(format!(
            "{} bytecode receipt(s) are not bound to the on-chain ELF hash or carry unmodelled flags: {}",
            bytecode_unbound.len(),
            subjects(&bytecode_unbound)
        ));
    }
    if !source.is_empty() {
        reasons.push(format!("{} source-level receipt(s) present", source.len()));
    }
    if !unmodelled.is_empty() {
        reasons.push(format!(
            "{} receipt(s) carry UNMODELLED_SYSCALL: the sBPF model does not cover every system call in the build",
            unmodelled.len()
        ));
    }
    GapAssessment {
        class: GapClass::ModelOnly,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lean::{BuildBinding, ReceiptOrigin};

    fn receipt(subject: Subject, binding: BuildBinding, unmodelled: bool) -> Receipt {
        Receipt {
            id: "abcdef0123456789".into(),
            origin: ReceiptOrigin::Directory,
            program: "P".into(),
            title: None,
            state: Some("accepted".into()),
            statement_hash: None,
            subject,
            build_hash: None,
            build_binding: binding,
            flags: if unmodelled {
                vec!["UNMODELLED_SYSCALL:0x1".into()]
            } else {
                vec![]
            },
            decoded_flags: vec![],
            unmodelled_syscall: unmodelled,
            bounty: None,
            standard: None,
            slot: None,
            prover: None,
            theorem: None,
            accepted: true,
        }
    }

    #[test]
    fn none_without_receipts() {
        assert_eq!(classify(&[]).class, GapClass::None);
        let mut r = receipt(Subject::Model, BuildBinding::NoBuildHash, false);
        r.accepted = false;
        assert_eq!(classify(&[r]).class, GapClass::None);
    }

    #[test]
    fn model_receipts_are_model_only() {
        let rs = vec![
            receipt(Subject::Model, BuildBinding::MatchesPadded, true),
            receipt(Subject::Model, BuildBinding::MatchesPadded, false),
        ];
        assert_eq!(classify(&rs).class, GapClass::ModelOnly);
        let rs = vec![receipt(Subject::Model, BuildBinding::NoBuildHash, false)];
        assert_eq!(classify(&rs).class, GapClass::ModelOnly);
    }

    #[test]
    fn source_receipts_are_source_level() {
        let rs = vec![
            receipt(Subject::Model, BuildBinding::NoBuildHash, false),
            receipt(Subject::Source, BuildBinding::NoBuildHash, false),
        ];
        assert_eq!(classify(&rs).class, GapClass::SourceLevel);
        let rs = vec![receipt(Subject::Source, BuildBinding::NoBuildHash, true)];
        assert_eq!(classify(&rs).class, GapClass::ModelOnly);
    }

    #[test]
    fn bytecode_requires_hash_binding_and_no_unmodelled_flags() {
        let rs = vec![receipt(
            Subject::Bytecode,
            BuildBinding::MatchesPadded,
            false,
        )];
        assert_eq!(classify(&rs).class, GapClass::BytecodeEquivalent);
        let rs = vec![receipt(
            Subject::Bytecode,
            BuildBinding::MatchesStripped,
            false,
        )];
        assert_eq!(classify(&rs).class, GapClass::BytecodeEquivalent);
        let rs = vec![receipt(Subject::Bytecode, BuildBinding::Differs, false)];
        assert_eq!(classify(&rs).class, GapClass::ModelOnly);
        let rs = vec![receipt(Subject::Bytecode, BuildBinding::NoBuildHash, false)];
        assert_eq!(classify(&rs).class, GapClass::ModelOnly);
        let rs = vec![receipt(
            Subject::Bytecode,
            BuildBinding::MatchesPadded,
            true,
        )];
        assert_eq!(classify(&rs).class, GapClass::ModelOnly);
        let rs = vec![
            receipt(Subject::Bytecode, BuildBinding::MatchesPadded, false),
            receipt(Subject::Model, BuildBinding::MatchesPadded, true),
        ];
        assert_eq!(classify(&rs).class, GapClass::ModelOnly);
    }
}
