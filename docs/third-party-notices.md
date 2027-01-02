# Third-party notices

## anomalyco/blood-p2p

Source: <https://github.com/anomalyco/blood-p2p> at `86eaf73502f3d351ded9b5ffea060f25c247b1b5`.

Adapted into XSH:

| Here | From |
| --- | --- |
| `tests/model/nat_router.xsh` and its test | `pkg/p2p_verify/patchbay_fabric_tests.blood` (router and network profiles), `pkg/p2p_verify/patchbay_dst_tests.blood` (`mv_router_expiry_delay_and_filters`) |
| `tests/model/nat_matrix.xsh` and its test | `pkg/p2p_verify/patchbay_fabric_tests.blood` (two-host fabric), `pkg/p2p_verify/patchbay_dst_tests.blood` (`mv_matrix`, `mv_degrade`) |
| `tests/contracts/identity.xsh`, `disguised_and_special_host_addresses` | `pkg/p2p_core/core_tests.blood` |

Its DTLS, SCTP, TURN, pairing and other cryptographic code is not used.

> MIT License
>
> Copyright (c) 2026 Anomaly
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.
