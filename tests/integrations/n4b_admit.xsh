##! N4-B usr admission wrapper pure tests: argv construction, exit mapping,
##! diagnostics and host error mapping.

use integrations.n4b.admit as admit
use integrations.n4.session as sess

test argv_construction {
  let base = admit.argv(
    "/usr-stage/dotfiles/base/.local/bin/agent-admit",
    "qualification",
    "xnet-n4b-sess-0123456789abcdef",
    "64M",
    null,
    null,
    null,
    ["/tools/xsh", "/xnet/integrations/n4b/owner.xsh", "drive"],
  )
  assert base == [
    "/usr-stage/dotfiles/base/.local/bin/agent-admit",
    "--class", "qualification",
    "--name", "xnet-n4b-sess-0123456789abcdef",
    "--memory-max", "64M",
    "--",
    "/tools/xsh", "/xnet/integrations/n4b/owner.xsh", "drive",
  ]
  let full = admit.argv(
    "/usr-stage/dotfiles/base/.local/bin/agent-admit",
    "qualification",
    "xnet-n4b-sess-0123456789abcdef",
    "128M",
    "32",
    "10m",
    "/state/n4b/host/sess/admit.ready",
    ["/tools/xsh", "owner.xsh"],
  )
  assert full == [
    "/usr-stage/dotfiles/base/.local/bin/agent-admit",
    "--class", "qualification",
    "--name", "xnet-n4b-sess-0123456789abcdef",
    "--memory-max", "128M",
    "--pids-max", "32",
    "--wait", "10m",
    "--ready", "/state/n4b/host/sess/admit.ready",
    "--",
    "/tools/xsh", "owner.xsh",
  ]
  let blank = admit.argv("/a", "qualification", "n", "64M", "", "", "", ["xsh"])
  assert blank == ["/a", "--class", "qualification", "--name", "n", "--memory-max", "64M", "--", "xsh"]
}

test exit_classification {
  assert admit.classify_exit(0, true) is admit.Admitted(0)
  assert admit.classify_exit(2, true) is admit.Refused(2)
  assert admit.classify_exit(69, true) is admit.Refused(69)
  assert admit.classify_exit(75, true) is admit.Refused(75)
  assert admit.classify_exit(78, true) is admit.Refused(78)
  assert admit.classify_exit(1, true) is admit.Failed(1)
  assert admit.classify_exit(70, true) is admit.Failed(70)
  assert admit.classify_exit(255, true) is admit.Failed(255)
  assert admit.classify_exit(137, false) is admit.Failed(137)
}

test exit_attribution {
  assert admit.attribute_run(admit.classify_exit(78, true), false) is admit.AdmissionRefused(78)
  assert admit.attribute_run(admit.classify_exit(2, true), false) is admit.AdmissionRefused(2)
  assert admit.attribute_run(admit.classify_exit(31, true), false) is admit.WrapperFailure(31)
  assert admit.attribute_run(admit.classify_exit(0, true), true) is admit.AdmittedSuccess(0)
  assert admit.attribute_run(admit.classify_exit(0, true), false) is admit.WrapperFailure(0)
  assert admit.attribute_run(admit.classify_exit(70, true), false) is admit.WrapperFailure(70)
  assert admit.attribute_run(admit.classify_exit(70, true), true) is admit.OwnerCrash(70)
  assert admit.attribute_run(admit.classify_exit(1, true), true) is admit.OwnerExit(1)
  assert admit.attribute_run(admit.classify_exit(69, true), true) is admit.OwnerExit(69)
  assert admit.attribute_run(admit.classify_exit(137, false), true) is admit.OwnerExit(137)
}

test diagnostic_and_error_mapping {
  let refused = admit.AdmitRun(
    outcome: admit.Refused(78),
    exit: 78,
    stdout: "",
    stderr: "agent-admit: this host declares admission limits, but /sys/fs/cgroup/experimental does not hold work\n",
  )
  assert admit.stderr_detail(refused) ==
    "agent-admit: this host declares admission limits, but /sys/fs/cgroup/experimental does not hold work"
  let fallback = admit.AdmitRun(outcome: admit.Refused(69), exit: 69, stdout: " too big \n", stderr: "  ")
  assert admit.stderr_detail(fallback) == "too big"

  let err = admit.map_to_error(admit.Refused(69), "  memory never fits  ")
  assert err.message == "admission refused: 69 memory never fits"
  assert sess.session_error_code(err) == 9
  let bare = admit.map_to_error(admit.Refused(75), "")
  assert bare.message == "admission refused: 75"
  assert sess.session_error_code(bare) == 9
  let usage = admit.map_to_error(admit.Refused(2), "bad flag")
  assert usage.message == "admission refused: 2 bad flag"
  assert sess.session_error_code(usage) == 9
  let failed = admit.map_to_error(admit.Failed(1), "boom")
  assert admit.error_text(failed) == "admission wrapper failed (1): boom"
  assert sess.session_error_code(failed) == 11
  assert admit.admission_refused_text(78, " limits ") == "admission refused: 78 limits"
  assert admit.admission_refused_text(69, "") == "admission refused: 69"
  assert admit.wrapper_failure_text(70, "") == "admission wrapper failed (70)"
  assert admit.wrapper_failure_text(70, "boom") == "admission wrapper failed (70): boom"
}
