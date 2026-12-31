import BirkinSpec.ClaimGate

open BirkinSpec.ClaimGate

/-- Parse one `kind:value` reference. A blank value is not a reference: the
reader cannot re-check it, so it is dropped rather than counted as evidence. -/
def parseEv (s : String) : Option Evidence :=
  let rest (n : Nat) : Option String :=
    let r := (s.drop n).toString
    if nonblank r then some r else none
  if s.startsWith "log:" then (rest 4).map Evidence.logLine
  else if s.startsWith "bin:" then (rest 4).map Evidence.binaryString
  else if s.startsWith "url:" then (rest 4).map Evidence.sourceUrl
  else if s.startsWith "msg:" then (rest 4).map Evidence.messageId
  else if s.startsWith "commit:" then (rest 7).map Evidence.commitHash
  else none

structure GateAcc where
  id : String := ""
  state : Bool := false
  items : List Utterance := []
  out : List String := []
  /-- Set when a record is malformed. The message is rejected whatever the
  records that follow say: a missing field must not remove content from the
  gate's checks. -/
  bad : Bool := false

def flush (a : GateAcc) : GateAcc :=
  if a.id == "" then a
  else
    let line :=
      if a.bad then s!"{a.id}|REJECT|malformed-record"
      else
        match gate ⟨a.state⟩ a.items with
        | .admit => s!"{a.id}|ADMIT"
        | .reject r => s!"{a.id}|REJECT|{r}"
    { a with out := a.out ++ [line], items := [], id := "", state := false, bad := false }

def step (a : GateAcc) (line : String) : GateAcc :=
  let parts := line.splitOn "|"
  match parts with
  | [] => a
  | k :: rest =>
    if k == "MSG" then
      match rest with
      | id :: _ => { flush a with id := id }
      | [] => { a with bad := true }
    else if k == "STATE" then
      match rest with
      | s :: _ => { a with state := s == "report" }
      | [] => { a with bad := true }
    else if k == "CLAIM" then
      match rest with
      | refs :: rest2 =>
        let ev := if refs == "-" then [] else (refs.splitOn ";").filterMap parseEv
        { a with items := a.items ++ [Utterance.claim ⟨String.intercalate "|" rest2, ev⟩] }
      | [] => { a with bad := true }
    else if k == "HYP" then
      match rest with
      | settle :: rest2 =>
        { a with items := a.items ++ [Utterance.hypothesis (String.intercalate "|" rest2) settle] }
      | [] => { a with bad := true }
    else if k == "PROSE" then
      { a with items := a.items ++ [Utterance.prose (String.intercalate "|" rest)] }
    else if k == "CLARIFY" then
      { a with items := a.items ++ [Utterance.clarify (String.intercalate "|" rest)] }
    else a

def main (args : List String) : IO UInt32 := do
  let path := match args with
    | p :: _ => p
    | [] => "report.gate"
  let content ← IO.FS.readFile path
  -- Normalise line endings first: a trailing carriage return would otherwise
  -- end up inside a message id or a state value and silently change the verdict.
  let records := (content.replace "\r" "").splitOn "\n"
  let a := flush (records.foldl step {})
  for l in a.out do
    IO.println l
  return 0
