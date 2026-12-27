##! Checks that sources.lock.json is well formed and that every pinned tool,
##! library, reference revision and dev-only image is completely identified.

use json

let lock = json.read(p"sources.lock.json")?.require(Map[Any])?
assert lock.get("schema_version")? == 1, "schema_version must be 1"
let inputs = lock.get("inputs")?.require(List[Map[Any]])?
var names: Map[Bool] = {}
for input in inputs {
  let name = input.get("name")?.require(Str)?
  assert !(name in names), f"duplicate input name {name}"
  names[name] = true
  let sha = input.get("sha256")?.require(Str)?
  assert rx"^[0-9a-f]{64}$".matches(sha), f"{name} has a malformed sha256"
  let size = input.get("size")?.require(Int)?
  assert size > 0, f"{name} has a non-positive size"
  let _ = input.get("version")?.require(Str)?
  let url = input.get("url")?.require(Str)?
  assert url.starts_with("https://"), f"{name} url is not https"
  let role = input.get("role")?.require(Str)?
  if role == "tool" {
    let _ = input.get("target")?.require(Str)?
  } else {
    assert role == "library", f"{name} has an unknown role"
  }
}
let target_tools = collect {
  for input in inputs {
    yield input.get("target")?.require(Str)? when input.get("role")? == "tool"
  }
}
for target in ["aarch64-apple-darwin", "aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl"] {
  assert target in target_tools, f"sources.lock.json has no tool pin for {target}"
  for product in ["xsh", "xsht"] {
    let found = [i for i in inputs if i.get("role")? == "tool" and i.get("target")? == target and i.get("name")?.require(Str)?.starts_with(product + "-")]
    assert found.len() == 1, f"sources.lock.json needs one {product} pin for {target}"
  }
}
let xsh_versions = [i.get("version")?.require(Str)? for i in inputs if i.get("name")?.require(Str)?.starts_with("xsh-")]
assert (xsh_versions |> unique-by { . } |> count()) == 1, "xsh pins mix releases"
let references = lock.get("references")?.require(List[Map[Any]])?
var repos: Map[Bool] = {}
for reference in references {
  let name = reference.get("name")?.require(Str)?
  assert !(name in repos), f"duplicate reference name {name}"
  repos[name] = true
  let repo = reference.get("repo")?.require(Str)?
  assert repo.count_chars() > 0, f"{name} has no repository"
  let commit = reference.get("commit")?.require(Str)?
  assert rx"^[0-9a-f]{40}$".matches(commit), f"{name} commit is not a full object id"
  let _ = reference.get("role")?.require(Str)?
  let _ = reference.get("note")?.require(Str)?
}
let devtools = lock.get("devtools")?.require(List[Map[Any]])?
for tool in devtools {
  let name = tool.get("name")?.require(Str)?
  assert rx"^sha256:[0-9a-f]{64}$".matches(tool.get("digest")?.require(Str)?), f"{name} digest is malformed"
}
print f"lock-ok inputs={inputs.len()} references={references.len()} devtools={devtools.len()}"
