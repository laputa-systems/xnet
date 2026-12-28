##! Controller client trust-pin negative tests that refuse before any network I/O.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use control.client as client

test connect_refuses_ca_file_digest_mismatch { |ctx| {
  let ca_path = fp"{ctx.temp_root}/ca.pem"
  ca_path.write(bytes.from_text("test-ca-bytes")?)
  let anchor = ctl.TrustAnchor(
    controller: "ctrl", ca_sha256: bytes.zero(32)?,
    endpoint: ctl.Endpoint(address: "192.0.2.1", port: 443, family: id.V4),
  )
  match client.connect(anchor, ca_path) {
    Ok(_) => fail "expected controller CA digest refusal",
    Err(xerr.XnetError.Denied { reason }) => {
      assert reason.find("does not match the pinned trust anchor") != null
    }
    Err(_) => fail "expected Denied controller CA digest refusal",
  }
  assert client.connect(anchor, fp"{ctx.temp_root}/missing.pem") is Err(_)
}}
