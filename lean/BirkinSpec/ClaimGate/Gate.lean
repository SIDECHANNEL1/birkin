import BirkinSpec.ClaimGate

open BirkinSpec.ClaimGate

def parseEv (s : String) : Option Evidence :=
  if s.startsWith "log:" then some (.logLine (s.drop 4).toString)
  else if s.startsWith "bin:" then some (.binaryString (s.drop 4).toString)
  else if s.startsWith "url:" then some (.sourceUrl (s.drop 4).toString)
  else if s.startsWith "msg:" then some (.messageId (s.drop 4).toString)
  else if s.startsWith "commit:" then some (.commitHash (s.drop 7).toString)
  else none

structure GateAcc where
  id : String := ""
  state : Bool := false
  items : List Utterance := []
  out : List String := []

def flush (a : GateAcc) : GateAcc :=
  if a.id == "" then a
  else
    let d := gate ⟨a.state⟩ a.items
    let line := match d with
      | .admit => s!"{a.id}|ADMIT"
      | .reject r => s!"{a.id}|REJECT|{r}"
    { a with out := a.out ++ [line], items := [], id := "", state := false }

def step (a : GateAcc) (line : String) : GateAcc :=
  let parts := line.splitOn "|"
  match parts with
  | [] => a
  | k :: rest =>
    if k == "MSG" then
      match rest with
      | id :: _ => { flush a with id := id }
      | [] => a
    else if k == "STATE" then
      match rest with
      | s :: _ => { a with state := s == "report" }
      | [] => a
    else if k == "CLAIM" then
      match rest with
      | refs :: rest2 =>
        let ev := if refs == "-" then [] else (refs.splitOn ";").filterMap parseEv
        { a with items := a.items ++ [Utterance.claim ⟨String.intercalate "|" rest2, ev⟩] }
      | [] => a
    else if k == "HYP" then
      match rest with
      | settle :: rest2 =>
        { a with items := a.items ++ [Utterance.hypothesis (String.intercalate "|" rest2) settle] }
      | [] => a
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
  let a := flush ((content.splitOn "\n").foldl step {})
  for l in a.out do
    IO.println l
  return 0
