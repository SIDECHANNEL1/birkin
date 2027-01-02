def parseForbidRanges : List Char → Option (List (Char × Char))
  | [] => some []
  | lo :: '-' :: hi :: rest => if lo.toNat > hi.toNat then none else (parseForbidRanges rest).map ((lo, hi) :: ·)
  | c :: rest => (parseForbidRanges rest).map ((c, c) :: ·)
def parseForbidClass : List Char → Option (Bool × List (Char × Char))
  | [] => none
  | '!' :: rest | '^' :: rest => if rest.isEmpty then none else (parseForbidRanges rest).map (true, ·)
  | cs => (parseForbidRanges cs).map (false, ·)
def splitForbidClass (acc : List Char) : List Char → Option (List Char × List Char)
  | [] => none
  | ']' :: rest => some (acc.reverse, rest)
  | c :: rest => splitForbidClass (c :: acc) rest
def matchForbidClass (spec : List Char) (ch : Char) : Bool :=
  if ch == '/' then false
  else match parseForbidClass spec with
    | none => false
    | some (neg, rs) =>
      let hit := rs.any (fun (lo, hi) => lo.toNat <= ch.toNat && ch.toNat <= hi.toNat)
      if neg then !hit else hit
def forbidMatchSeg (matchRest : List Char → Bool) : List Char → Bool
  | [] => matchRest []
  | '/' :: ts => matchRest ('/' :: ts)
  | t :: ts => matchRest (t :: ts) || forbidMatchSeg matchRest ts
def forbidAfterSlash (matchRest : List Char → Bool) : List Char → Bool
  | [] => false
  | '/' :: ts => matchRest ts || forbidAfterSlash matchRest ts
  | _ :: ts => forbidAfterSlash matchRest ts
def forbidMatchAux : Nat → List Char → List Char → Bool
  | 0, _, _ => false
  | _ + 1, [], [] => true
  | _ + 1, [], _ :: _ => false
  | fuel + 1, '*' :: '*' :: '/' :: ps, ts => forbidMatchAux fuel ps ts || forbidAfterSlash (forbidMatchAux fuel ps) ts
  | fuel + 1, '*' :: '*' :: ps, ts => globMatchStar (forbidMatchAux fuel ps) ts
  | fuel + 1, '*' :: ps, ts => forbidMatchSeg (forbidMatchAux fuel ps) ts
  | _ + 1, _ :: _, [] => false
  | fuel + 1, '?' :: ps, t :: ts => (t != '/') && forbidMatchAux fuel ps ts
  | fuel + 1, '[' :: ps, t :: ts =>
    match splitForbidClass [] ps with
    | some (spec, rest) => matchForbidClass spec t && forbidMatchAux fuel rest ts
    | none => ('[' == t) && forbidMatchAux fuel ps ts
  | fuel + 1, p :: ps, t :: ts => (p == t) && forbidMatchAux fuel ps ts
def forbidGlobMatchChars (pat text : List Char) : Bool := forbidMatchAux (pat.length + 1) pat text
def matchesAnyForbidGlobChars (pats : List (List Char)) (text : List Char) : Bool :=
  pats.any (fun p => forbidGlobMatchChars p text)

def hasChar (c : Char) : List Char → Bool
  | [] => false
  | x :: xs => (x == c) || hasChar c xs

def startsWithChars : List Char → List Char → Bool
  | [], _ => true
  | _ :: _, [] => false
  | p :: ps, t :: ts => (p == t) && startsWithChars ps ts

def takeLitPrefix : List Char → List Char
  | [] => []
  | p :: ps => if p == '*' || p == '?' || p == '[' then [] else p :: takeLitPrefix ps

def isCommonChar (p : Char) : Bool :=
  p == ':' || p == '.' || p == '_' || p == 'e' || p == 's' || p == 'r' || p == 't' ||
  p == 'a' || p == 'i' || p == 'o' || p == 'n' || p == 'l' || p == 'c' || p == 'd' || p == 'm'

def forbidPickRare : List Char → Option Char
  | [] => none
  | p :: ps =>
    if p == '*' || p == '?' || p == '/' then forbidPickRare ps
    else if p == '[' then none
    else if isCommonChar p then
      match forbidPickRare ps with
      | some c => some c
      | none => some p
    else some p

inductive CompiledForbidPat where
  | prefixLit (pfx : List Char) (pat : List Char)
  | starAnchor (req : Char) (pat : List Char)
  | general (pat : List Char)

def compileForbidPat (pat : List Char) : CompiledForbidPat :=
  match takeLitPrefix pat with
  | p :: ps => CompiledForbidPat.prefixLit (p :: ps) pat
  | [] => match forbidPickRare pat with
    | some c => CompiledForbidPat.starAnchor c pat
    | none => CompiledForbidPat.general pat

def matchCompiledForbid (text : List Char) : CompiledForbidPat → Bool
  | CompiledForbidPat.prefixLit pfx pat =>
    if startsWithChars pfx text then forbidGlobMatchChars pat text else false
  | CompiledForbidPat.starAnchor req pat =>
    if hasChar req text then forbidGlobMatchChars pat text else false
  | CompiledForbidPat.general pat => forbidGlobMatchChars pat text

structure ScopedImportFact where
  ruleId : String
  rawImport : List Char
  resolvedPath : Option (List Char)
  deriving DecidableEq, Repr

structure ForbiddenRuleFact where
  id : String
  forbidPatterns : List (List Char)
  deriving DecidableEq, Repr

def importViolatesRule (r : ForbiddenRuleFact) (imp : ScopedImportFact) : Bool :=
  if r.id != imp.ruleId then false
  else
    matchesAnyForbidGlobChars r.forbidPatterns imp.rawImport ||
      match imp.resolvedPath with
      | some rp => matchesAnyForbidGlobChars r.forbidPatterns rp
      | none => false

def forbiddenHit (rules : List ForbiddenRuleFact) (imp : ScopedImportFact) : Bool :=
  rules.any (fun r => importViolatesRule r imp)

def noForbiddenImportsBool (rules : List ForbiddenRuleFact) (imps : List ScopedImportFact) : Bool :=
  imps.all (fun imp => !forbiddenHit rules imp)

def noForbiddenImportsFast (rules : List ForbiddenRuleFact) (imps : List ScopedImportFact) : Bool :=
  let crules := rules.map (fun r => (r.id, r.forbidPatterns.map compileForbidPat))
  imps.all (fun imp => !(crules.any (fun cr =>
    if cr.1 != imp.ruleId then false
    else
      cr.2.any (matchCompiledForbid imp.rawImport) ||
        match imp.resolvedPath with
        | some rp => cr.2.any (matchCompiledForbid rp)
        | none => false)))

private theorem globMatchStar_hasChar {f : List Char → Bool} {c : Char} :
    ∀ {ts : List Char}, globMatchStar f ts = true → (∀ xs, f xs = true → hasChar c xs = true) → hasChar c ts = true
  | [], h, hf => hf [] h
  | t :: ts, h, hf => by
    simp only [globMatchStar, Bool.or_eq_true] at h
    rcases h with h1 | h2
    · exact hf (t :: ts) h1
    · simp only [hasChar, Bool.or_eq_true]; exact Or.inr (globMatchStar_hasChar h2 hf)

private theorem forbidMatchSeg_hasChar {f : List Char → Bool} {c : Char} :
    ∀ {ts : List Char}, forbidMatchSeg f ts = true → (∀ xs, f xs = true → hasChar c xs = true) → hasChar c ts = true
  | [], h, hf => hf [] h
  | t :: ts, h, hf => by
    by_cases hslash : t = '/'
    · subst hslash; exact hf ('/' :: ts) h
    · have h' : forbidMatchSeg f (t :: ts) = (f (t :: ts) || forbidMatchSeg f ts) := by
        simp [forbidMatchSeg]
      rw [h', Bool.or_eq_true] at h
      rcases h with h1 | h2
      · exact hf (t :: ts) h1
      · simp only [hasChar, Bool.or_eq_true]; exact Or.inr (forbidMatchSeg_hasChar h2 hf)

private theorem forbidAfterSlash_hasChar {f : List Char → Bool} {c : Char} :
    ∀ {ts : List Char}, forbidAfterSlash f ts = true → (∀ xs, f xs = true → hasChar c xs = true) → hasChar c ts = true
  | [], h, _ => by simp [forbidAfterSlash] at h
  | t :: ts, h, hf => by
    by_cases hslash : t = '/'
    · subst hslash
      simp only [forbidAfterSlash, Bool.or_eq_true] at h
      rcases h with h1 | h2
      · simp only [hasChar, Bool.or_eq_true]; exact Or.inr (hf ts h1)
      · simp only [hasChar, Bool.or_eq_true]; exact Or.inr (forbidAfterSlash_hasChar h2 hf)
    · have h' : forbidAfterSlash f (t :: ts) = forbidAfterSlash f ts := by
        simp [forbidAfterSlash]
      rw [h'] at h
      simp only [hasChar, Bool.or_eq_true]; exact Or.inr (forbidAfterSlash_hasChar h hf)

private theorem forbidPickRare_skip {p : Char} (ps : List Char) (hp : p = '*' ∨ p = '?' ∨ p = '/') :
    forbidPickRare (p :: ps) = forbidPickRare ps := by
  rcases hp with rfl | rfl | rfl <;> simp [forbidPickRare]

private theorem forbidMatchAux_pickRare :
    ∀ (fuel : Nat) (pat ts : List Char) (c : Char),
      forbidMatchAux fuel pat ts = true → forbidPickRare pat = some c → hasChar c ts = true
  | 0, _, _, _, h, _ => by simp [forbidMatchAux] at h
  | fuel + 1, pat, ts, c, h, hp => by
    cases pat with
    | nil => simp [forbidPickRare] at hp
    | cons p ps =>
      by_cases hstar : p = '*'
      · subst hstar
        cases ps with
        | nil => simp [forbidPickRare] at hp
        | cons p1 ps1 =>
          by_cases hstar2 : p1 = '*'
          · subst hstar2
            cases ps1 with
            | nil =>
              have hnil : forbidPickRare ['*', '*'] = none := by decide
              rw [hnil] at hp; cases hp
            | cons p2 ps2 =>
              by_cases hslash : p2 = '/'
              · subst hslash
                simp only [forbidMatchAux, Bool.or_eq_true] at h
                rw [forbidPickRare_skip _ (Or.inl rfl), forbidPickRare_skip _ (Or.inl rfl), forbidPickRare_skip _ (Or.inr (Or.inr rfl))] at hp
                rcases h with h1 | h2
                · exact forbidMatchAux_pickRare fuel ps2 ts c h1 hp
                · exact forbidAfterSlash_hasChar h2 (fun xs hx => forbidMatchAux_pickRare fuel ps2 xs c hx hp)
              · have hm : forbidMatchAux (fuel + 1) ('*' :: '*' :: p2 :: ps2) ts = globMatchStar (forbidMatchAux fuel (p2 :: ps2)) ts := by
                  simp [forbidMatchAux, hslash]
                rw [hm] at h
                rw [forbidPickRare_skip _ (Or.inl rfl), forbidPickRare_skip _ (Or.inl rfl)] at hp
                exact globMatchStar_hasChar h (fun xs hx => forbidMatchAux_pickRare fuel (p2 :: ps2) xs c hx hp)
          · have hm : forbidMatchAux (fuel + 1) ('*' :: p1 :: ps1) ts = forbidMatchSeg (forbidMatchAux fuel (p1 :: ps1)) ts := by
              simp [forbidMatchAux, hstar2]
            rw [hm] at h
            rw [forbidPickRare_skip _ (Or.inl rfl)] at hp
            exact forbidMatchSeg_hasChar h (fun xs hx => forbidMatchAux_pickRare fuel (p1 :: ps1) xs c hx hp)
      · by_cases hq : p = '?'
        · subst hq
          cases ts with
          | nil => simp [forbidMatchAux] at h
          | cons t ts =>
            simp only [forbidMatchAux, Bool.and_eq_true] at h
            rw [forbidPickRare_skip _ (Or.inr (Or.inl rfl))] at hp
            simp only [hasChar, Bool.or_eq_true]
            exact Or.inr (forbidMatchAux_pickRare fuel ps ts c h.2 hp)
        · by_cases hbr : p = '['
          · subst hbr; simp [forbidPickRare] at hp
          · cases ts with
            | nil =>
              have hm : forbidMatchAux (fuel + 1) (p :: ps) [] = false := by
                simp [forbidMatchAux, hstar]
              rw [hm] at h; cases h
            | cons t ts =>
              have hm : forbidMatchAux (fuel + 1) (p :: ps) (t :: ts) = ((p == t) && forbidMatchAux fuel ps ts) := by
                simp [forbidMatchAux, hstar]
              rw [hm, Bool.and_eq_true] at h
              have hp' : forbidPickRare (p :: ps) =
                (if p == '/' then forbidPickRare ps
                 else if isCommonChar p then match forbidPickRare ps with | some c => some c | none => some p
                 else some p) := by
                simp [forbidPickRare, beq_false_of_ne hstar, beq_false_of_ne hq, beq_false_of_ne hbr]
              rw [hp'] at hp
              simp only [hasChar, Bool.or_eq_true]
              by_cases hslash : p = '/'
              · subst hslash; simp at hp; exact Or.inr (forbidMatchAux_pickRare fuel ps ts c h.2 hp)
              · simp only [beq_false_of_ne hslash] at hp
                by_cases hcom : isCommonChar p = true
                · simp only [hcom] at hp
                  cases hrec : forbidPickRare ps with
                  | some d => rw [hrec] at hp; cases hp; exact Or.inr (forbidMatchAux_pickRare fuel ps ts c h.2 hrec)
                  | none => rw [hrec] at hp; cases hp; exact Or.inl (beq_iff_eq.mpr (beq_iff_eq.mp h.1).symm)
                · have hnc : isCommonChar p = false := Bool.eq_false_iff.mpr hcom
                  simp only [hnc] at hp; cases hp
                  exact Or.inl (beq_iff_eq.mpr (beq_iff_eq.mp h.1).symm)

private theorem forbidMatchAux_takeLitPrefix :
    ∀ (fuel : Nat) (pat ts : List Char),
      forbidMatchAux fuel pat ts = true → startsWithChars (takeLitPrefix pat) ts = true
  | 0, _, _, h => by simp [forbidMatchAux] at h
  | fuel + 1, [], _, _ => by simp [takeLitPrefix, startsWithChars]
  | fuel + 1, p :: ps, ts, h => by
    by_cases hw : (p == '*' || p == '?' || p == '[') = true
    · simp [takeLitPrefix, hw, startsWithChars]
    · have hnf : (p == '*' || p == '?' || p == '[') = false := Bool.eq_false_iff.mpr hw
      have h1 : p ≠ '*' := fun e => by subst e; simp at hnf
      have h2 : p ≠ '?' := fun e => by subst e; simp at hnf
      have h3 : p ≠ '[' := fun e => by subst e; simp at hnf
      cases ts with
      | nil =>
        have hm : forbidMatchAux (fuel + 1) (p :: ps) [] = false := by
          simp [forbidMatchAux, h1]
        rw [hm] at h; cases h
      | cons t ts =>
        have hm : forbidMatchAux (fuel + 1) (p :: ps) (t :: ts) = ((p == t) && forbidMatchAux fuel ps ts) := by
          simp [forbidMatchAux, h1]
        rw [hm, Bool.and_eq_true] at h
        have htp : takeLitPrefix (p :: ps) = p :: takeLitPrefix ps := by
          simp [takeLitPrefix, hnf]
        rw [htp, startsWithChars, Bool.and_eq_true]
        exact ⟨h.1, forbidMatchAux_takeLitPrefix fuel ps ts h.2⟩

private theorem forbidGlobMatchChars_implies_compiled (pat text : List Char)
    (h : forbidGlobMatchChars pat text = true) :
    matchCompiledForbid text (compileForbidPat pat) = true := by
  simp only [compileForbidPat]
  split
  · rename_i p ps htp
    simp only [matchCompiledForbid]
    have hs := forbidMatchAux_takeLitPrefix (pat.length + 1) pat text h
    rw [htp] at hs
    simp [hs, h]
  · split
    · rename_i req hpr
      simp only [matchCompiledForbid]
      have hc := forbidMatchAux_pickRare (pat.length + 1) pat text req h hpr
      simp [hc, h]
    · simp [matchCompiledForbid, h]

theorem noForbiddenImportsFast_sound {rules : List ForbiddenRuleFact} {imps : List ScopedImportFact}
    (h : noForbiddenImportsFast rules imps = true) :
    ∀ imp ∈ imps, forbiddenHit rules imp = false := by
  intro imp himp
  have hall := List.all_eq_true.mp h imp himp
  simp only [Bool.not_eq_true'] at hall
  cases hfb : forbiddenHit rules imp
  · rfl
  · rcases List.any_eq_true.mp hfb with ⟨r, hr, himp_r⟩
    have hid : (r.id != imp.ruleId) = false := by
      cases hv : (r.id != imp.ruleId)
      · rfl
      · simp [importViolatesRule, hv] at himp_r
    simp only [importViolatesRule, hid] at himp_r
    have himp_r' : (matchesAnyForbidGlobChars r.forbidPatterns imp.rawImport ||
        match imp.resolvedPath with
        | some rp => matchesAnyForbidGlobChars r.forbidPatterns rp
        | none => false) = true := himp_r
    rw [Bool.or_eq_true] at himp_r'
    have hcr : (r.id, r.forbidPatterns.map compileForbidPat) ∈ rules.map (fun r => (r.id, r.forbidPatterns.map compileForbidPat)) :=
      List.mem_map.mpr ⟨r, hr, rfl⟩
    have hf : (rules.map (fun r => (r.id, r.forbidPatterns.map compileForbidPat))).any (fun cr =>
      if cr.1 != imp.ruleId then false
      else
        cr.2.any (matchCompiledForbid imp.rawImport) ||
          match imp.resolvedPath with
          | some rp => cr.2.any (matchCompiledForbid rp)
          | none => false) = true := by
      refine List.any_eq_true.mpr ⟨(r.id, r.forbidPatterns.map compileForbidPat), hcr, ?_⟩
      simp only [hid]
      rcases himp_r' with hraw | hres
      · rcases List.any_eq_true.mp hraw with ⟨p, hp, hm⟩
        have h1 : (List.map compileForbidPat r.forbidPatterns).any (matchCompiledForbid imp.rawImport) = true :=
          List.any_eq_true.mpr ⟨compileForbidPat p, List.mem_map.mpr ⟨p, hp, rfl⟩, forbidGlobMatchChars_implies_compiled p imp.rawImport hm⟩
        simp [h1]
      · cases hpath : imp.resolvedPath with
        | none => rw [hpath] at hres; cases hres
        | some rp =>
          rw [hpath] at hres
          rcases List.any_eq_true.mp hres with ⟨p, hp, hm⟩
          have h2 : (List.map compileForbidPat r.forbidPatterns).any (matchCompiledForbid rp) = true :=
            List.any_eq_true.mpr ⟨compileForbidPat p, List.mem_map.mpr ⟨p, hp, rfl⟩, forbidGlobMatchChars_implies_compiled p rp hm⟩
          simp [h2]
    rw [hf] at hall
    cases hall

theorem noForbiddenImportsBool_sound {rules : List ForbiddenRuleFact} {imps : List ScopedImportFact}
    (h : noForbiddenImportsBool rules imps = true) :
    ∀ imp ∈ imps, forbiddenHit rules imp = false := by
  intro imp himp
  have hb := List.all_eq_true.mp h imp himp
  cases hhit : forbiddenHit rules imp
  · rfl
  · simp [hhit] at hb

theorem noForbiddenImportsBool_append {rules : List ForbiddenRuleFact}
    {xs ys : List ScopedImportFact}
    (hx : ∀ imp ∈ xs, forbiddenHit rules imp = false)
    (hy : ∀ imp ∈ ys, forbiddenHit rules imp = false) :
    ∀ imp ∈ xs ++ ys, forbiddenHit rules imp = false := by
  intro imp himp
  rcases List.mem_append.mp himp with h | h
  · exact hx imp h
  · exact hy imp h
