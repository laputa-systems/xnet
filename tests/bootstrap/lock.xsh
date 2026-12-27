##! The pinned source lock covers every supported target and names exact revisions.

use json

test lock_covers_three_targets_and_exact_revisions {
  let lock = json.read(p"sources.lock.json")?.require(Map[Any])?
  assert lock.get("schema_version")? == 1
  let inputs = lock.get("inputs")?.require(List[Map[Any]])?
  let names = [item.get("name")?.require(Str)? for item in inputs]
  assert names.len() >= 7
  for target in ["aarch64-apple-darwin", "aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl"] {
    for product in ["xsh", "xsht"] {
      let found = [item for item in inputs if item.get("role")? == "tool" and item.get("target")? == target and item.get("name")?.require(Str)?.starts_with(product + "-")]
      assert found.len() == 1, f"one {product} pin for {target}"
    }
  }
  assert "buildlib-xsh" in names
  assert (names |> unique-by { . } |> count()) == names.len()
  for item in inputs {
    assert rx"^[0-9a-f]{64}$".matches(item.get("sha256")?.require(Str)?)
  }
  let references = lock.get("references")?.require(List[Map[Any]])?
  assert references.len() >= 9
  for reference in references {
    assert rx"^[0-9a-f]{40}$".matches(reference.get("commit")?.require(Str)?)
  }
  let devtools = lock.get("devtools")?.require(List[Map[Any]])?
  assert devtools.len() >= 1
  for tool in devtools {
    assert rx"^sha256:[0-9a-f]{64}$".matches(tool.get("digest")?.require(Str)?)
  }
}
