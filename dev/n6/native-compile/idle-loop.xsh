##! Minimal idle workload for the N6-B-UNIT-002 memory measurement harness
##! (`dev/n6/native-compile/measure.xsh --mode interpreted-baseline`): sleep in
##! a bounded loop so the runtime reaches steady state and the harness can
##! sample it before terminating the process. No network, files or other
##! effects; lab-only, qualification_claim=false.

use time

var ticks = 0
while ticks < 2000 {
  let _ = time.sleep(500ms)?
  ticks += 1
}
