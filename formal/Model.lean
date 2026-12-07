import RpBff

/-!
# `rpbff-model`: the models as a program

Reads one request per line on stdin and prints the model's answer on stdout, one line per
request. `tests/lean_model.rs` runs the Rust functions on the same inputs and compares.

Bytes are written in lower-case hex. A jar is `-` (empty) or `name:value,name:value,...`
with name and value in hex. A change list is `-` or `s:name:value` / `r:name` joined by `,`.

    returnTo <hex>            -> <hex>
    cookiePairs <hex>         -> jar
    join <jar>                -> none | some <hex>
    set <hex sealed> <jar>    -> none | some <changes>
    clear <jar>               -> changes
-/

open RpBff

def hexChar (n : Nat) : Char := Char.ofNat (if n < 10 then 48 + n else 87 + n)

def encodeHex (b : Bytes) : String :=
  String.ofList (b.flatMap fun x => [hexChar (x.toNat / 16), hexChar (x.toNat % 16)])

def hexVal (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - 48)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 87)
  else none

def decodeHexList : List Char → Option Bytes
  | [] => some []
  | [_] => none
  | a :: b :: rest => do
    let hi ← hexVal a
    let lo ← hexVal b
    let tail ← decodeHexList rest
    pure ((hi * 16 + lo).toUInt8 :: tail)

def decodeHex (s : String) : Option Bytes := decodeHexList s.toList

def encodePairs (ps : List (Bytes × Bytes)) : String :=
  if ps.isEmpty then "-"
  else ",".intercalate (ps.map fun (n, v) => encodeHex n ++ ":" ++ encodeHex v)

def decodePairs (s : String) : Option (List (Bytes × Bytes)) :=
  if s == "-" then some []
  else
    (s.splitOn ",").mapM fun p =>
      match p.splitOn ":" with
      | [n, v] => do
        let n ← decodeHex n
        let v ← decodeHex v
        pure (n, v)
      | _ => none

def encodeChange : Session.Change → String
  | .set n v => "s:" ++ encodeHex n ++ ":" ++ encodeHex v
  | .remove n => "r:" ++ encodeHex n

def encodeChanges (cs : List Session.Change) : String :=
  if cs.isEmpty then "-" else ",".intercalate (cs.map encodeChange)

def answer (line : String) : String :=
  match line.splitOn " " with
  | ["returnTo", h] =>
    match decodeHex h with
    | some b => encodeHex (ReturnTo.parse b)
    | none => "error bad hex"
  | ["cookiePairs", h] =>
    match decodeHex h with
    | some b => encodePairs (CookiePair.cookiePairs b)
    | none => "error bad hex"
  | ["join", j] =>
    match decodePairs j with
    | some jar =>
      match Session.joinSession jar with
      | some sealed => "some " ++ encodeHex sealed
      | none => "none"
    | none => "error bad jar"
  | ["set", h, j] =>
    match decodeHex h, decodePairs j with
    | some sealed, some jar =>
      match Session.setSession sealed jar with
      | some cs => "some " ++ encodeChanges cs
      | none => "none"
    | _, _ => "error bad argument"
  | ["clear", j] =>
    match decodePairs j with
    | some jar => encodeChanges (Session.clearSession jar)
    | none => "error bad jar"
  | _ => "error unknown request"

partial def loop (input : IO.FS.Stream) (output : IO.FS.Stream) : IO Unit := do
  let line ← input.getLine
  if line.isEmpty then
    output.flush
  else
    let line := String.ofList (line.toList.filter fun c => c ≠ '\n' && c ≠ '\r')
    output.putStrLn (answer line)
    -- One answer per request, at once: the Rust side reads each batch before it sends the next.
    output.flush
    loop input output

def main : IO Unit := do
  loop (← IO.getStdin) (← IO.getStdout)
