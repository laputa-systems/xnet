##! The installed VM driver must reject invalid seed digests before staging.

use process

test installed_vm_requires_each_system_runtime_digest { |_|
  let valid = "0123456789abcdef".repeat(4)?
  for row in [
    {stage: "lab2-stage", image: "unknown", first: "", second: "", rejected: "XNET_VM_XSH_SHA256"},
    {stage: "lab2-stage", image: "0123456789abcdef", first: "", second: "", rejected: "XNET_VM_XSH_SHA256"},
    {stage: "lab3-stage", image: "", first: "unknown", second: valid, rejected: "XNET_VM_ROLLBACK_GEN1_XSH_SHA256"},
    {stage: "lab3-stage", image: "", first: valid, second: "", rejected: "XNET_VM_ROLLBACK_GEN2_XSH_SHA256"},
    {stage: "lab3-stage", image: "", first: valid, second: valid.upper(), rejected: "XNET_VM_ROLLBACK_GEN2_XSH_SHA256"},
  ] {
    let command = process.command_argv(p"/bin/sh", ["sh", "dev/n6/vm/run.sh", row.stage], env: {
      XNET_VM_HOST: "local",
      XNET_VM_XSH_SHA256: row.image,
      XNET_VM_ROLLBACK_GEN1_XSH_SHA256: row.first,
      XNET_VM_ROLLBACK_GEN2_XSH_SHA256: row.second,
    })
    let result = process.capture(command)?
    let errors = result.stderr as Str
    assert result.status.exit_code()? == 1, errors
    assert f"{row.rejected} must be a lowercase SHA-256 digest" in errors, errors
  }
}
