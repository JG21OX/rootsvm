/-
Model of the RootSVM attestation registry instructions.

The model follows the checks in `programs/rootsvm-registry/src`. Keys and
hashes are natural numbers. Loader program addresses are natural numbers. A
registry account address is modeled as the list of its PDA seeds, which is
injective by construction, so two registry accounts have the same address
exactly when they have the same seeds.

The theorems are about this model. They are not proofs about the compiled
sBPF bytecode.
-/

namespace RootsvmRegistry

abbrev Key := Nat
abbrev Hash := Nat
/-- A loader program address. -/
abbrev ProgramId := Nat
/-- A registry account address, represented by its PDA seeds. -/
abbrev Pda := List Nat

/-- Upgrade authority stored in a target's ProgramData account. -/
inductive Authority where
  | frozen
  | upgradeable (key : Key)
  deriving DecidableEq, Repr

/-- A BPF Upgradeable Loader program and its ProgramData account. -/
structure Target where
  program : ProgramId
  programdata : Nat
  deploySlot : Nat
  /-- ProgramData account's data length in bytes, including the 45-byte header. -/
  programdataLen : Nat
  authority : Authority
  deriving DecidableEq, Repr

structure Commitment where
  target : ProgramId
  programdata : Nat
  hash : Hash
  hashKind : Nat
  committer : Key
  frozen : Bool
  deploySlot : Nat
  commitSlot : Nat
  /-- ProgramData account's data length in bytes, including the 45-byte header. -/
  programdataLen : Nat
  deriving DecidableEq, Repr

structure Attestation where
  commitment : Pda
  verifier : Key
  linkKind : Nat
  status : Nat
  nonce : Nat
  revoked : Bool
  attestedSlot : Nat
  revokedSlot : Nat
  deriving DecidableEq, Repr

/-- Seeds of a commitment PDA: `["commitment", target, hash]`. -/
def commitmentPda (target : ProgramId) (hash : Hash) : Pda := [0, target, hash]

/-- Seeds of an attestation PDA: `["attestation", commitment, verifier, link_kind, nonce]`.
The commitment address is itself a seed list, so its entries are inlined. -/
def attestationPda (commitment : Pda) (verifier : Key) (linkKind nonce : Nat) : Pda :=
  1 :: commitment ++ [verifier, linkKind, nonce]

theorem commitmentPda_injective {t₁ t₂ h₁ h₂ : Nat}
    (h : commitmentPda t₁ h₁ = commitmentPda t₂ h₂) : t₁ = t₂ ∧ h₁ = h₂ := by
  simpa [commitmentPda] using h

theorem attestationPda_injective {c₁ c₂ : Pda} {v₁ v₂ l₁ l₂ n₁ n₂ : Nat}
    (h : attestationPda c₁ v₁ l₁ n₁ = attestationPda c₂ v₂ l₂ n₂) :
    c₁ = c₂ ∧ v₁ = v₂ ∧ l₁ = l₂ ∧ n₁ = n₂ := by
  simp only [attestationPda] at h
  have h' := (List.cons.inj h).2
  have hl : c₁.length = c₂.length := by
    have := congrArg List.length h'
    simp at this
    omega
  obtain ⟨hc, ht⟩ := List.append_inj h' hl
  simp only [List.cons.injEq, and_true] at ht
  exact ⟨hc, ht⟩

theorem commitmentPda_ne_attestationPda (t h : Nat) (c : Pda) (v l n : Nat) :
    commitmentPda t h ≠ attestationPda c v l n := by
  simp [commitmentPda, attestationPda]

/-- Registry state. Accounts are stored under their addresses. -/
structure State where
  targets : List (ProgramId × Target)
  commitments : List (Pda × Commitment)
  attestations : List (Pda × Attestation)

def lookup {κ α : Type} [DecidableEq κ] : List (κ × α) → κ → Option α
  | [], _ => none
  | (k, v) :: rest, key => if k = key then some v else lookup rest key

def replace {α : Type} (key : Pda) (value : α) : List (Pda × α) → List (Pda × α)
  | [] => []
  | (k, v) :: rest => if k = key then (k, value) :: rest else (k, v) :: replace key value rest

theorem lookup_append_new {α : Type} (xs : List (Pda × α)) (k key : Pda) (v : α)
    (h : lookup xs k = none) :
    lookup (xs ++ [(k, v)]) key = if k = key then some v else lookup xs key := by
  induction xs with
  | nil =>
    by_cases hk : k = key <;> simp [lookup, hk]
  | cons hd tl ih =>
    obtain ⟨k', v'⟩ := hd
    by_cases hk' : k' = key
    · subst hk'
      have hne : ¬ k = k' := by
        intro hkk
        subst hkk
        simp [lookup] at h
      simp [lookup, hne]
    · by_cases hkk : k' = k
      · subst hkk
        simp [lookup] at h
      · simp [lookup, hk', hkk] at h ⊢
        exact ih h

theorem lookup_append_other {α : Type} (xs : List (Pda × α)) (k key : Pda) (v : α)
    (h : k ≠ key) : lookup (xs ++ [(k, v)]) key = lookup xs key := by
  induction xs with
  | nil => simp [lookup, h]
  | cons hd tl ih =>
    obtain ⟨k', v'⟩ := hd
    by_cases hk' : k' = key
    · simp [lookup, hk']
    · simp [lookup, hk', ih]

theorem lookup_replace_same {α : Type} (xs : List (Pda × α)) (key : Pda) (v : α) :
    lookup (replace key v xs) key = (lookup xs key).map (fun _ => v) := by
  induction xs with
  | nil => rfl
  | cons hd tl ih =>
    obtain ⟨k, w⟩ := hd
    by_cases hk : k = key
    · subst hk
      simp [replace, lookup]
    · simp [replace, lookup, hk, ih]

theorem lookup_replace_other {α : Type} (xs : List (Pda × α)) (key other : Pda) (v : α)
    (h : key ≠ other) : lookup (replace key v xs) other = lookup xs other := by
  induction xs with
  | nil => rfl
  | cons hd tl ih =>
    obtain ⟨k, w⟩ := hd
    by_cases hk : k = key
    · subst hk
      have hko : ¬ k = other := h
      simp [replace, lookup, hko]
    · by_cases ho : k = other
      · subst ho
        simp [replace, lookup, hk]
      · simp [replace, lookup, hk, ho, ih]

/-! ## Instructions -/

structure CommitInput where
  payer : Key
  authority : Key
  authoritySigned : Bool
  target : ProgramId
  programdata : Nat
  commitment : Pda
  hashKind : Nat
  hash : Hash
  slot : Nat

def commit (s : State) (i : CommitInput) : Option State :=
  match lookup s.targets i.target with
  | none => none
  | some t =>
    if i.programdata ≠ t.programdata then none
    else if i.hash = 0 ∨ i.hashKind > 1 then none
    else if i.commitment ≠ commitmentPda t.program i.hash then none
    else if (lookup s.commitments i.commitment).isSome then none
    else
      match t.authority with
      | .frozen =>
        some { s with commitments := s.commitments ++ [(i.commitment, {
          target := t.program, programdata := t.programdata, hash := i.hash,
          hashKind := i.hashKind, committer := i.payer, frozen := true,
          deploySlot := t.deploySlot, commitSlot := i.slot, programdataLen := t.programdataLen })] }
      | .upgradeable a =>
        if i.authoritySigned ∧ i.authority = a then
          some { s with commitments := s.commitments ++ [(i.commitment, {
            target := t.program, programdata := t.programdata, hash := i.hash,
            hashKind := i.hashKind, committer := a, frozen := false,
            deploySlot := t.deploySlot, commitSlot := i.slot, programdataLen := t.programdataLen })] }
        else none

structure AttestInput where
  verifier : Key
  verifierSigned : Bool
  commitment : Pda
  attestation : Pda
  linkKind : Nat
  status : Nat
  nonce : Nat
  hasEvidence : Bool
  slot : Nat

def attest (s : State) (i : AttestInput) : Option State :=
  if !i.verifierSigned then none
  else if i.linkKind > 4 ∨ i.status > 2 ∨ !i.hasEvidence then none
  else match lookup s.commitments i.commitment with
  | none => none
  | some _ =>
    if i.attestation ≠ attestationPda i.commitment i.verifier i.linkKind i.nonce then none
    else if (lookup s.attestations i.attestation).isSome then none
    else some { s with attestations := s.attestations ++ [(i.attestation, {
      commitment := i.commitment, verifier := i.verifier, linkKind := i.linkKind,
      status := i.status, nonce := i.nonce, revoked := false,
      attestedSlot := i.slot, revokedSlot := 0 })] }

structure RevokeInput where
  signer : Key
  signerSigned : Bool
  attestation : Pda
  slot : Nat

def revoke (s : State) (i : RevokeInput) : Option State :=
  if !i.signerSigned then none
  else match lookup s.attestations i.attestation with
  | none => none
  | some a =>
    if i.attestation ≠ attestationPda a.commitment a.verifier a.linkKind a.nonce then none
    else if i.signer ≠ a.verifier then none
    else if a.revoked then none
    else
      let revoked := { a with revoked := true, revokedSlot := i.slot }
      some { s with attestations := replace i.attestation revoked s.attestations }

inductive Instruction where
  | commit (input : CommitInput)
  | attest (input : AttestInput)
  | revoke (input : RevokeInput)

def step (s : State) (ix : Instruction) : Option State :=
  match ix with
  | .commit i => commit s i
  | .attest i => attest s i
  | .revoke i => revoke s i

/-! ## Success conditions -/

/-- What a successful Commit establishes. -/
theorem commit_some (s s' : State) (i : CommitInput) (h : commit s i = some s') :
    ∃ t c, lookup s.targets i.target = some t ∧
      i.programdata = t.programdata ∧
      i.hash ≠ 0 ∧ i.hashKind ≤ 1 ∧
      i.commitment = commitmentPda t.program i.hash ∧
      lookup s.commitments i.commitment = none ∧
      (match t.authority with
        | .frozen => c.committer = i.payer ∧ c.frozen = true
        | .upgradeable a =>
          i.authoritySigned = true ∧ i.authority = a ∧ c.committer = a ∧ c.frozen = false) ∧
      c.target = t.program ∧ c.programdata = t.programdata ∧ c.hash = i.hash ∧
      c.deploySlot = t.deploySlot ∧ c.programdataLen = t.programdataLen ∧
      s'.commitments = s.commitments ++ [(i.commitment, c)] ∧
      s'.attestations = s.attestations := by
  unfold commit at h
  cases ht : lookup s.targets i.target with
  | none => simp [ht] at h
  | some t =>
    simp only [ht] at h
    by_cases hpd : i.programdata ≠ t.programdata
    · simp [hpd] at h
    by_cases hh : i.hash = 0 ∨ i.hashKind > 1
    · simp [hpd, hh] at h
    by_cases hpda : i.commitment ≠ commitmentPda t.program i.hash
    · simp [hpd, hh, hpda] at h
    by_cases hold : (lookup s.commitments i.commitment).isSome = true
    · simp [hpd, hh, hpda, hold] at h
    simp only [hpd, hh, hpda, hold, ↓reduceIte] at h
    have hpd' : i.programdata = t.programdata := by simpa using hpd
    have hpda' : i.commitment = commitmentPda t.program i.hash := by simpa using hpda
    have hnone : lookup s.commitments i.commitment = none := by simpa using hold
    have hhash : i.hash ≠ 0 ∧ i.hashKind ≤ 1 := by
      constructor
      · intro h0
        exact hh (Or.inl h0)
      · exact Nat.le_of_not_lt (fun hlt => hh (Or.inr hlt))
    cases ha : t.authority with
    | frozen =>
      simp only [ha] at h
      cases h
      refine ⟨t, _, rfl, hpd', hhash.1, hhash.2, hpda', hnone, ?_, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
      rw [ha]
      exact And.intro rfl rfl
    | upgradeable a =>
      simp only [ha] at h
      by_cases hsig : i.authoritySigned ∧ i.authority = a
      · simp only [hsig, ↓reduceIte] at h
        cases h
        refine ⟨t, _, rfl, hpd', hhash.1, hhash.2, hpda', hnone, ?_, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
        rw [ha]
        exact ⟨hsig.1, hsig.2, rfl, rfl⟩
      · simp [hsig] at h

theorem attest_some (s s' : State) (i : AttestInput) (h : attest s i = some s') :
    i.verifierSigned = true ∧
    (lookup s.commitments i.commitment).isSome ∧
    i.attestation = attestationPda i.commitment i.verifier i.linkKind i.nonce ∧
    lookup s.attestations i.attestation = none ∧
    s'.attestations = s.attestations ++ [(i.attestation, {
      commitment := i.commitment, verifier := i.verifier, linkKind := i.linkKind,
      status := i.status, nonce := i.nonce, revoked := false,
      attestedSlot := i.slot, revokedSlot := 0 })] ∧
    s'.commitments = s.commitments := by
  unfold attest at h
  cases hs : i.verifierSigned
  · simp [hs] at h
  simp only [hs, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
  split at h
  · simp at h
  cases hc : lookup s.commitments i.commitment with
  | none => simp [hc] at h
  | some c =>
    simp only [hc] at h
    split at h
    · simp at h
    · rename_i hpda
      split at h
      · simp at h
      · rename_i hold
        cases h
        exact ⟨rfl, by simp [hc], by simpa using hpda, by simpa using hold, rfl, rfl⟩

theorem revoke_some (s s' : State) (i : RevokeInput) (h : revoke s i = some s') :
    ∃ a, lookup s.attestations i.attestation = some a ∧
      i.signerSigned = true ∧
      i.attestation = attestationPda a.commitment a.verifier a.linkKind a.nonce ∧
      i.signer = a.verifier ∧ a.revoked = false ∧
      s'.attestations = replace i.attestation { a with revoked := true, revokedSlot := i.slot }
        s.attestations ∧
      s'.commitments = s.commitments := by
  unfold revoke at h
  by_cases hsig : (!i.signerSigned) = true
  · simp [hsig] at h
  simp only [hsig, ↓reduceIte] at h
  cases ha : lookup s.attestations i.attestation with
  | none => simp [ha] at h
  | some a =>
    simp only [ha] at h
    by_cases hpda : i.attestation ≠ attestationPda a.commitment a.verifier a.linkKind a.nonce
    · simp [hpda] at h
    by_cases hv : i.signer ≠ a.verifier
    · simp [hpda, hv] at h
    by_cases hr : a.revoked = true
    · simp [hpda, hv, hr] at h
    simp only [hpda, hv, hr, ↓reduceIte] at h
    cases h
    exact ⟨a, rfl, by simpa using hsig, by simpa using hpda, by simpa using hv, by simpa using hr,
      rfl, rfl⟩

/-! ## Invariants -/

/-- Every stored commitment sits at the PDA of its own target and hash. -/
def CommitmentsBound (s : State) : Prop :=
  ∀ key c, lookup s.commitments key = some c → key = commitmentPda c.target c.hash

/-- Every stored attestation sits at the PDA of its own fields and names a stored commitment. -/
def AttestationsBound (s : State) : Prop :=
  ∀ key a, lookup s.attestations key = some a →
    key = attestationPda a.commitment a.verifier a.linkKind a.nonce ∧
    (lookup s.commitments a.commitment).isSome

/-- Invariant 1: commit authority. -/
theorem commit_authority (s s' : State) (i : CommitInput) (t : Target)
    (ht : lookup s.targets i.target = some t) (h : commit s i = some s') :
    ∃ c, lookup s'.commitments i.commitment = some c ∧
      match t.authority with
      | .frozen => c.committer = i.payer ∧ c.frozen = true
      | .upgradeable a =>
        i.authoritySigned = true ∧ i.authority = a ∧ c.committer = a ∧ c.frozen = false := by
  obtain ⟨t', c, ht', _, _, _, _, hnone, hauth, _, _, _, _, _, happ, _⟩ := commit_some s s' i h
  rw [ht] at ht'
  cases ht'
  refine ⟨c, ?_, hauth⟩
  rw [happ, lookup_append_new _ _ _ _ hnone]
  simp

/-- Invariant 2: commitment binding. -/
theorem commitment_binding (s s' : State) (i : CommitInput) (t : Target)
    (ht : lookup s.targets i.target = some t) (h : commit s i = some s') :
    ∃ c, lookup s'.commitments i.commitment = some c ∧
      i.commitment = commitmentPda t.program i.hash ∧
      c.target = t.program ∧ c.programdata = t.programdata ∧ c.hash = i.hash ∧
      c.deploySlot = t.deploySlot ∧ c.programdataLen = t.programdataLen := by
  obtain ⟨t', c, ht', _, _, _, hpda, hnone, _, htarget, hpd, hhash, hslot, hlen, happ, _⟩ :=
    commit_some s s' i h
  rw [ht] at ht'
  cases ht'
  refine ⟨c, ?_, hpda, htarget, hpd, hhash, hslot, hlen⟩
  rw [happ, lookup_append_new _ _ _ _ hnone]
  simp

/-- Invariant 3: commitments are write-once. No instruction changes or removes an
existing commitment. -/
theorem commitments_write_once (s s' : State) (ix : Instruction) (key : Pda) (c : Commitment)
    (hl : lookup s.commitments key = some c) (h : step s ix = some s') :
    lookup s'.commitments key = some c := by
  cases ix with
  | commit i =>
    obtain ⟨_, c', _, _, _, _, _, hnone, _, _, _, _, _, _, happ, _⟩ := commit_some s s' i h
    rw [happ]
    by_cases hk : i.commitment = key
    · subst hk
      rw [hl] at hnone
      simp at hnone
    · rw [lookup_append_other _ _ _ _ hk]
      exact hl
  | attest i =>
    obtain ⟨_, _, _, _, _, hc⟩ := attest_some s s' i h
    rw [hc]
    exact hl
  | revoke i =>
    obtain ⟨_, _, _, _, _, _, _, hc⟩ := revoke_some s s' i h
    rw [hc]
    exact hl

/-- Invariant 4: attestation authorship. -/
theorem attestation_authorship (s s' : State) (i : AttestInput) (h : attest s i = some s') :
    i.verifierSigned = true ∧
    ∃ a, lookup s'.attestations i.attestation = some a ∧
      a.verifier = i.verifier ∧ a.commitment = i.commitment ∧
      (lookup s'.commitments a.commitment).isSome := by
  obtain ⟨hsig, hc, _, hnone, happ, hcs⟩ := attest_some s s' i h
  let a : Attestation := ⟨i.commitment, i.verifier, i.linkKind, i.status, i.nonce, false, i.slot, 0⟩
  refine ⟨hsig, ⟨a, ?_, rfl, rfl, ?_⟩⟩
  · rw [happ, lookup_append_new _ _ _ _ hnone]
    simp [a]
  · rw [hcs]
    exact hc

/-- An attestation can only be created for a stored commitment. -/
theorem attest_requires_commitment (s s' : State) (i : AttestInput) (h : attest s i = some s') :
    (lookup s.commitments i.commitment).isSome :=
  (attest_some s s' i h).2.1

/-- Invariant 5a: revocation succeeds only for the signing verifier of an active attestation. -/
theorem revoke_by_author_only (s s' : State) (i : RevokeInput) (h : revoke s i = some s') :
    ∃ a, lookup s.attestations i.attestation = some a ∧
      i.signerSigned = true ∧ i.signer = a.verifier ∧ a.revoked = false := by
  obtain ⟨a, ha, hsig, _, hv, hr, _, _⟩ := revoke_some s s' i h
  exact ⟨a, ha, hsig, hv, hr⟩

/-- Invariant 5b: revocation sets `revoked` and `revokedSlot` and changes no other attestation. -/
theorem revoke_changes_only_state (s s' : State) (i : RevokeInput) (h : revoke s i = some s') :
    s'.commitments = s.commitments ∧
    (∃ a, lookup s.attestations i.attestation = some a ∧
      lookup s'.attestations i.attestation =
        some { a with revoked := true, revokedSlot := i.slot }) ∧
    ∀ key, key ≠ i.attestation → lookup s'.attestations key = lookup s.attestations key := by
  obtain ⟨a, ha, _, _, _, _, happ, hc⟩ := revoke_some s s' i h
  refine ⟨hc, ⟨a, ha, ?_⟩, ?_⟩
  · rw [happ, lookup_replace_same, ha]
    rfl
  · intro key hk
    rw [happ]
    exact lookup_replace_other _ _ _ _ (Ne.symm hk)

/-- Commit and Attest never change an existing attestation. -/
theorem create_preserves_attestations (s s' : State) (i : AttestInput) (key : Pda)
    (a : Attestation) (hl : lookup s.attestations key = some a) (h : attest s i = some s') :
    lookup s'.attestations key = some a := by
  obtain ⟨_, _, _, hnone, happ, _⟩ := attest_some s s' i h
  rw [happ]
  by_cases hk : i.attestation = key
  · subst hk
    rw [hl] at hnone
    simp at hnone
  · rw [lookup_append_other _ _ _ _ hk]
    exact hl

theorem commit_preserves_attestations (s s' : State) (i : CommitInput) (key : Pda)
    (a : Attestation) (hl : lookup s.attestations key = some a) (h : commit s i = some s') :
    lookup s'.attestations key = some a := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hatt⟩ := commit_some s s' i h
  rw [hatt]
  exact hl

/-- Invariant 5c: a revoked attestation never becomes active again. -/
theorem revoked_stays_revoked (s s' : State) (ix : Instruction) (key : Pda) (a : Attestation)
    (hl : lookup s.attestations key = some a) (hr : a.revoked = true) (h : step s ix = some s') :
    ∃ a', lookup s'.attestations key = some a' ∧ a'.revoked = true := by
  cases ix with
  | commit i => exact ⟨a, commit_preserves_attestations s s' i key a hl h, hr⟩
  | attest i => exact ⟨a, create_preserves_attestations s s' i key a hl h, hr⟩
  | revoke i =>
    obtain ⟨b, hb, _, _, _, _, happ, _⟩ := revoke_some s s' i h
    by_cases hk : i.attestation = key
    · subst hk
      refine ⟨⟨b.commitment, b.verifier, b.linkKind, b.status, b.nonce, true, b.attestedSlot, i.slot⟩, ?_, rfl⟩
      rw [happ, lookup_replace_same, hb]
      rfl
    · refine ⟨a, ?_, hr⟩
      rw [happ, lookup_replace_other _ _ _ _ hk]
      exact hl

/-- Records are never removed: a stored commitment stays stored. -/
theorem commitments_never_removed (s s' : State) (ix : Instruction) (key : Pda) (c : Commitment)
    (hl : lookup s.commitments key = some c) (h : step s ix = some s') :
    (lookup s'.commitments key).isSome := by
  rw [commitments_write_once s s' ix key c hl h]
  rfl

/-- Records are never removed: a stored attestation stays stored. -/
theorem attestations_never_removed (s s' : State) (ix : Instruction) (key : Pda) (a : Attestation)
    (hl : lookup s.attestations key = some a) (h : step s ix = some s') :
    (lookup s'.attestations key).isSome := by
  cases ix with
  | commit i => rw [commit_preserves_attestations s s' i key a hl h]; rfl
  | attest i => rw [create_preserves_attestations s s' i key a hl h]; rfl
  | revoke i =>
    obtain ⟨b, hb, _, _, _, _, happ, _⟩ := revoke_some s s' i h
    by_cases hk : i.attestation = key
    · subst hk
      rw [happ, lookup_replace_same, hb]
      rfl
    · rw [happ, lookup_replace_other _ _ _ _ hk, hl]
      rfl

/-- The binding invariants hold after every successful instruction if they held before. -/
theorem bound_preserved (s s' : State) (ix : Instruction)
    (hcb : CommitmentsBound s) (hab : AttestationsBound s) (h : step s ix = some s') :
    CommitmentsBound s' ∧ AttestationsBound s' := by
  cases ix with
  | commit i =>
    obtain ⟨t, c, _, _, _, _, hpda, hnone, _, htarget, _, hhash, _, _, happ, hatt⟩ :=
      commit_some s s' i h
    constructor
    · intro key c' hl
      rw [happ] at hl
      rw [lookup_append_new _ _ _ _ hnone] at hl
      by_cases hk : i.commitment = key
      · subst hk
        simp at hl
        subst hl
        rw [htarget, hhash]
        exact hpda
      · simp [hk] at hl
        exact hcb key c' hl
    · intro key a hl
      rw [hatt] at hl
      obtain ⟨h1, h2⟩ := hab key a hl
      refine ⟨h1, ?_⟩
      have := commitments_write_once s s' (.commit i) a.commitment
      by_cases hex : ∃ c0, lookup s.commitments a.commitment = some c0
      · obtain ⟨c0, hc0⟩ := hex
        rw [this c0 hc0 h]
        rfl
      · -- the commitment list only grows
        rw [happ]
        by_cases hk : i.commitment = a.commitment
        · rw [← hk, lookup_append_new _ _ _ _ hnone]
          simp
        · rw [lookup_append_other _ _ _ _ hk]
          exact h2
  | attest i =>
    obtain ⟨_, hc, hpda, hnone, happ, hcs⟩ := attest_some s s' i h
    constructor
    · intro key c hl
      rw [hcs] at hl
      exact hcb key c hl
    · intro key a hl
      rw [happ] at hl
      rw [hcs]
      rw [lookup_append_new _ _ _ _ hnone] at hl
      by_cases hk : i.attestation = key
      · subst hk
        simp at hl
        subst hl
        exact ⟨hpda, hc⟩
      · simp [hk] at hl
        exact hab key a hl
  | revoke i =>
    obtain ⟨b, hb, _, hpda, _, _, happ, hcs⟩ := revoke_some s s' i h
    constructor
    · intro key c hl
      rw [hcs] at hl
      exact hcb key c hl
    · intro key a hl
      rw [happ] at hl
      rw [hcs]
      by_cases hk : i.attestation = key
      · subst hk
        rw [lookup_replace_same, hb] at hl
        simp at hl
        subst hl
        obtain ⟨_, h2⟩ := hab i.attestation b hb
        exact ⟨hpda, h2⟩
      · rw [lookup_replace_other _ _ _ _ hk] at hl
        exact hab key a hl

/-! ## Invariant 6: lamports -/

/-- Lamports held by the payer or verifier, by the new PDA, and by all other accounts. -/
structure Balances where
  payer : Nat
  pda : Nat
  others : Nat
  deriving DecidableEq, Repr

/-- Creating a PDA moves the rent shortfall from the payer to the PDA. -/
def fundPda (b : Balances) (rent : Nat) : Balances :=
  let shortfall := rent - b.pda
  { payer := b.payer - shortfall, pda := b.pda + shortfall, others := b.others }

theorem fundPda_conserves (b : Balances) (rent : Nat)
    (hp : rent - b.pda ≤ b.payer) (hr : b.pda ≤ rent) :
    (fundPda b rent).payer + (fundPda b rent).pda + (fundPda b rent).others =
      b.payer + b.pda + b.others := by
  simp only [fundPda]
  omega

theorem fundPda_others_unchanged (b : Balances) (rent : Nat) :
    (fundPda b rent).others = b.others := rfl

/-! ## Invariant 8: canonical decoding -/

/-- Instruction data after the tag. `extra` and `uriBytes` count trailing bytes. -/
inductive Raw where
  | commit (hashKind : Nat) (hash : Hash) (extra : Nat)
  | attest (linkKind status nonce uriLen uriBytes : Nat)
  | revoke (extra : Nat)
  | unknown
  deriving DecidableEq, Repr

/-- Decoding accepts exactly the encodings the program accepts. -/
def decode : Raw → Option Raw
  | .commit k _ extra => if k ≤ 1 ∧ extra = 0 then some (.commit k 0 extra) else none
  | .attest l s _ len bytes =>
    if l ≤ 4 ∧ s ≤ 2 ∧ len ≤ 96 ∧ bytes = len then some (.attest l s 0 len bytes) else none
  | .revoke extra => if extra = 0 then some (.revoke extra) else none
  | .unknown => none

theorem decode_rejects_trailing_commit (k h extra : Nat) (hx : extra ≠ 0) :
    decode (.commit k h extra) = none := by
  simp [decode, hx]

theorem decode_rejects_bad_hash_kind (k h extra : Nat) (hk : 1 < k) :
    decode (.commit k h extra) = none := by
  simp [decode]
  omega

theorem decode_rejects_bad_attest (l s n len bytes : Nat)
    (hb : ¬(l ≤ 4 ∧ s ≤ 2 ∧ len ≤ 96 ∧ bytes = len)) :
    decode (.attest l s n len bytes) = none := by
  simp [decode, hb]

theorem decode_rejects_trailing_revoke (extra : Nat) (hx : extra ≠ 0) :
    decode (.revoke extra) = none := by
  simp [decode, hx]

theorem decode_rejects_unknown : decode .unknown = none := rfl

end RootsvmRegistry
