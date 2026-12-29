##! Laputa installed-generation activation and rollback model tests for the
##! N6-F-UNIT-002 consumer fixture.

use integrations.n6.generation_record as gen

test unconfirmed_candidate_falls_back_to_current {
  let record = gen.initial("gen-1")
  assert record.running == "gen-1" and record.current == "gen-1" and record.fallback == "gen-1"
  let activated = gen.activate(record, "gen-2")?
  assert activated.pending != null and (activated.pending ?? "") == "gen-2"
  assert activated.pending_kind == "activate"
  let first = gen.boot(activated, "gen-2")?
  assert first.running == "gen-2" and first.boot_attempts == 1 and first.pending != null and (first.pending ?? "") == "gen-2"
  # Not confirmed: the next boot starts the confirmed generation again.
  let second = gen.boot(first, "gen-1")?
  assert second.running == "gen-1"
  assert second.current == "gen-1"
  assert second.pending == null
  assert second.failure != null and (second.failure ?? "") == "gen-2"
  assert gen.activate(record, "gen-1") is Err(_)
  assert gen.activate(record, "gen-1") is Err(_)
}

test confirm_promotes_and_keeps_fallback {
  let activated = gen.activate(gen.initial("gen-1"), "gen-2")?
  let running = gen.boot(activated, "gen-2")?
  let confirmed = gen.confirm(running)?
  assert confirmed.current == "gen-2"
  assert confirmed.running == "gen-2"
  assert confirmed.fallback == "gen-1"
  assert confirmed.pending == null
  # The next boot stays on the confirmed generation.
  let rebooted = gen.boot(confirmed, "gen-2")?
  assert rebooted.running == "gen-2" and rebooted.current == "gen-2" and rebooted.fallback == "gen-1"
  # Confirming with nothing pending is refused.
  assert gen.confirm(rebooted) is Err(_)
  # A second candidate must differ from current and running.
  assert gen.activate(rebooted, "gen-2") is Err(_)
}

test rollback_to_fallback_needs_confirm {
  let confirmed = gen.confirm(gen.boot(gen.activate(gen.initial("gen-1"), "gen-2")?, "gen-2")?)?
  let staged = gen.rollback(confirmed)?
  assert staged.pending != null and (staged.pending ?? "") == "gen-1"
  assert staged.pending_kind == "rollback"
  assert staged.current == "gen-2" and staged.fallback == "gen-1"
  let booted = gen.boot(staged, "gen-1")?
  assert booted.running == "gen-1"
  assert booted.current == "gen-2"
  assert booted.boot_attempts == 1
  # Unconfirmed rollback returns to the confirmed generation at the next boot.
  let fell_back = gen.boot(booted, "gen-2")?
  assert fell_back.running == "gen-2" and fell_back.current == "gen-2"
  assert fell_back.pending == null
  assert fell_back.failure != null and (fell_back.failure ?? "") == "gen-1"
  # Confirming the rollback makes gen-1 current and keeps gen-2 as fallback.
  let confirmed_rollback = gen.confirm(booted)?
  assert confirmed_rollback.current == "gen-1"
  assert confirmed_rollback.fallback == "gen-2"
  assert confirmed_rollback.pending == null
}

test rollback_abandons_pending_candidate_and_record_round_trip {
  let activated = gen.activate(gen.initial("gen-1"), "gen-2")?
  let abandoned = gen.rollback(activated)?
  assert abandoned.pending == null
  assert abandoned.current == "gen-1"
  assert abandoned.running == "gen-1"
  assert abandoned.failure != null and (abandoned.failure ?? "") == "gen-2"
  assert gen.rollback(gen.initial("gen-1")) is Err(_)
  let text = gen.encode_record(abandoned)
  let parsed = gen.parse_record(text)?
  assert parsed == abandoned
  let no_failure = gen.initial("gen-1")
  assert gen.parse_record(gen.encode_record(no_failure))? == no_failure
  assert gen.parse_record("running=gen-1\ncurrent=gen-1\n") is Err(_)
  assert gen.parse_record("running=gen-1\ncurrent=gen-1\nfallback=gen-1\npending=-\npending_kind=none\nboot_attempts=-1\nfailure=-\n") is Err(_)
}
