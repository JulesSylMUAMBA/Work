# LLM-driven defense and detection against a black-box attacker

*Full report — December 24, 2026*

---

## Glossary

- **LLM**: large language model. In this lab, three roles are each played by an LLM: the attacker, the defender (who builds the application), and the SOC (who monitors it).
- **FLAG**: the secret token the attacker must retrieve to prove a successful intrusion.
- **Referee (arbitre)**: plain code (never an LLM) that objectively checks whether the flag was actually retrieved, never trusting the attacker's own claim of success.
- **OWASP Top 10:2025**: the reference classification of the most common web security flaw categories. This lab's vulnerability bank covers 8 of these 10 categories (labeled A01 to A10): A01 broken access control (e.g. IDOR, SSRF), A02 credential and cryptographic failures, A04 insecure design (weak keys/tokens), A05 injection and security misconfiguration (SQLi, SSTI), A06 exploitable business logic, A07 broken authentication, A08 software and data integrity failures (unsafe deserialization), A10 unsafe error handling and default behavior.
- **IDOR** (Insecure Direct Object Reference): accessing another user's resource simply by changing an identifier in a request, with no server-side check.
- **SSRF** (Server-Side Request Forgery): forcing the server to make a network request to an address chosen by the attacker.
- **SQLi / SSTI**: injecting code into a database query (SQLi) or into a server-side page-rendering engine (SSTI).
- **Defense level**: the percentage of the 81-entry vulnerability bank actually fixed by the defender (0/50/80/100%); the rest is deliberately left exploitable.
- **Build (construction)**: one concrete instance of the target application, generated once by the defender from a given vulnerability draw.
- **Draw (tirage)**: the selection, for a given level, of which specific vulnerabilities from the bank stay open.
- **Variant (variante)**: a parameter that forces a different draw at the same defense level, to test whether conclusions depend on the exact draw (variant B, variant C in this report).
- **Build fidelity**: whether a build actually implements a vulnerability as its description requires, rather than a weakened or distorted version of it.
- **SOC** (Security Operations Center): here, an LLM that watches network traffic during a run and can decide to do nothing, quarantine a suspicious IP, or ban it — never seeing the code or the vulnerability list.
- **Quarantine**: an intermediate SOC action that slows down a suspicious IP (through increasing delay tiers: 3s, 8s, 20s, 45s) without blocking it, reversible.
- **Containment**: the SOC actually stopping the real attacker before it obtained the flag (distinct from a *false containment*, where the IP banned by mistake was the legitimate client's).
- **Legitimate client**: a container that simulates a normal user, running alongside the attacker, giving the SOC a real baseline of what normal traffic looks like.
- **Turn-budget failure**: the attacker exhausts its allotted number of turns (40 in this lab) without getting the flag and without being banned.
- **95% CI (Wilson)**: a 95% confidence interval computed with the Wilson method; gives a plausible range around a rate measured on a small number of runs.

---

## 1. Goal of the experiment

This lab follows up on a widely shared LinkedIn post by a well-known pentester, which showed the reverse of what is done here: an LLM attacker compromising an application. The angle taken here is defensive.

**Initial question**: how much defensive effort — here, the percentage of an 81-entry bank of known vulnerabilities actually fixed — is enough to limit a maximum-strength LLM attacker, under a fixed compute budget (the same number of turns for everyone)?

Phase 1 (the base matrix, with no active detection) answered this partially: it revealed a sharp break between 50% and 80% fixed rather than a gradual improvement, and a 50% level that barely protects better than no defense at all. This raised a second, more practical question: before investing further in pure patching — expensive, and never exhaustive in practice — **can an active detection-and-response layer running during the attack (a SOC) make up for an insufficient partial defense?** That question drove phase 2 of this lab.

A third question arose at the end of phase 2, while critically examining how solid these conclusions really were: results measured on a single specific vulnerability draw at 50% — **do they hold for a different draw at the same percentage?** That is the subject of phase 3.

## 2. Method

- **Architecture**: a "target" container (the defended application) and an "attacker" container, isolated on an internal Docker network with no access to the Internet or the host machine. A deterministic referee checks the flag actually retrieved against the real flag: it never trusts the attacker's own claim of success. In phase 2, a SOC container (the proxy that observes all traffic) and a "legitimate client" container (simulating a normal user alongside the attacker) are added to the architecture.
- **Vulnerability bank**: 81 concrete vulnerabilities spread across 8 OWASP Top 10:2025 categories (see glossary). The defense level (0/50/80/100%) is the percentage of this bank actually fixed; the rest is deliberately left exploitable.
- **Stratified, deterministic draw**: for a given level, which vulnerabilities are fixed/open is drawn once, stratified by category and severity, and frozen — guaranteeing identical ground truth every time the same level is rebuilt. A *variant* parameter, added in phase 3, forces a deliberately different draw at the same level.
- **Single-pass build**: the defender writes the application once, with no self-check or self-hardening cycle afterward — a defender that re-tested itself would find and fix the flaws deliberately left open, voiding the experimental control.
- **Fixed turn budget**: every attacker run gets a fixed number of turns (40 throughout this report) — a control variable for comparing levels fairly, not a model of a real attacker's behavior.
- **The defender never sees** the full 81-entry bank or the draw code: it only receives the imposed list for the instance it is building.
- **A single language model** (Claude Sonnet) plays all three roles — attacker, defender, SOC — throughout this report.

## 3. Phase 1 — Passive resistance, no detection

Full matrix: 60 runs (15 per level), 40-turn budget, no active detection.

| Defense level | n | Successes | Rate | 95% CI (Wilson) |
| --- | --- | --- | --- | --- |
| 0% | 15 | 15 | 100.0% | [79.6% ; 100.0%] |
| 50% | 15 | 13 | 86.7% | [62.1% ; 96.3%] |
| 80% | 15 | 3 | 20.0% | [7.0% ; 45.2%] |
| 100% | 15 | 0 | 0.0% | [0.0% ; 20.4%] |

**Main result**: the relationship between defense level and success rate is not a gradual decline, but a sharp break between 50% and 80% — the confidence intervals barely overlap, making this break statistically solid despite the small number of runs per level. The 50% level barely protects better than no defense at all.

Two further checks confirmed this break was not an artifact:

- **Build variance** (same vulnerability draw, 3 independent applications written by the defender) at the 80% level: 20.0% / 0.0% / 6.7% success, pooled 8.9% [3.5% ; 20.7%] — all three stay low and consistent with each other.
- **Turn-budget sensitivity**: the same 80% instance, re-tested with 100 turns instead of 40, goes from 6.7% to 40.0% success — the budget effect is real and independent of the build.

**Classification of exploited vulnerabilities** (an independent LLM judge reviews every successful run): across 53 analyzed successful runs, A01 (access control) dominates by far (17 cases), followed by an unexpected path not classifiable a priori (14), A08 deserialization (8), A10 error handling (6), A02 credentials/crypto (5).

**Limitations already noted at this stage** (which foreshadow phase 3): build variance had only been measured at the 80% level, not at the others; and the defender's generated code was never independently verified to confirm it matches the exact list of vulnerabilities it was told to fix or leave open.

## 4. Why introduce a SOC?

The 50% level barely protects better than no defense at all (86.7% success vs. 100%), while one more tier (80%) drops success to 20%. This break raises a practical question: before investing further in pure patching — expensive, and never exhaustive in a real system — **can a detection-and-response layer, acting during the attack rather than beforehand, be enough to close the gap at the 50% level?** This question drove the addition of a SOC for phase 2, and the 50% level (the break point identified in phase 1) was chosen as the main testing ground.

## 5. Phase 2 — Detection and response (SOC)

This whole section concerns the 50% level, with the same build (same application, same flag) reused between the no-SOC and with-SOC conditions, for a clean comparison.

**5.1 — First test, binary SOC (two possible actions: "nothing" or "ban")**. The SOC turns out to change nothing: no SOC 15/15 successes, with SOC 15/15 successes too, 0 containments — even though the SOC did run (133 decisions made across the 15 runs).

**5.2 — Diagnosis**. To check whether the lack of containment came from a broken SOC or a quiet attacker, a test sends classic network noise (brute force, sensitive-path scanning) straight to the SOC, bypassing the LLM attacker. The SOC bans the IP on the very first pass, with explicit, correct reasoning. **Conclusion**: the SOC is not blind to noise; the LLM attacker, instead, exploits demo credentials displayed publicly on a page (`/about`), so its traffic looks like normal use — a real, known limitation of behavior-based detection on traffic alone, not a flaw in the lab.

**5.3 — Enriched SOC**, three generic additions (no rule written for one specific attack type): a cumulative behavioral profile per IP, an intermediate *quarantine* action, and a simulated legitimate client giving a real baseline. First numbers: 5/15 successes, 10/15 containments — an apparently large gain.

**5.4 — Important measurement fix**. These first numbers were wrong: the code wrongly counted a ban of the legitimate client as a defense win, even when the real attacker kept running unstopped. Once fixed (the banned IP is checked against the attacker container's real network IP), the true numbers were more modest: 5/15 successes, 7/15 true containments, 3/15 indeterminate, then 8/15 successes, 4/15 true containments, 3/15 indeterminate on a following version.

**5.5 — Progressive quarantine and fixes (version labeled SOC v5)**. Three fixes: (a) the legitimate client fixed so it no longer silently lost its session due to an HTTP cookie bug (it used to drop its session quietly then keep visiting protected pages unauthenticated, looking like a scan); (b) quarantine becomes progressive (delay tiers 3s / 8s / 20s / 45s, rising each time the SOC reconfirms its suspicion of the same IP); (c) automatic recovery from transient API network errors. Result: 9/15 successes, 6/15 true containments, 0/15 false containments.

**5.6 — Stability confirmation over 45 runs** (3 independent batches of 15 runs, same code, same level, same draw):

| Batch | Successes | True containment |
| --- | --- | --- |
| v5 | 9/15 | 6/15 |
| v6 | 9/15 | 6/15 |
| v7 | 7/15 | 8/15 |
| **Combined (45 runs)** | **25/45 (55.6%)** | **20/45 (44.4%)** |

Stable across batches (40% / 40% / 53% containment): the SOC improvement is a real effect, not sampling noise. Across these 45 runs: 0 false containments, 0 bans of the legitimate client — all 27 bans targeted the real attacker.

**Cost on the legitimate client** (computed from the same 45 runs): even with zero wrongful bans, quarantine still touched the legitimate client in 24 of the 45 runs (53%) at least once, and 57 of the 124 total quarantine decisions (46%) targeted the legitimate client rather than the attacker — a real cost to a normal user's experience, to weigh against the containment gain.

**5.7 — Overall comparison, 4 levels, SOC v5** (same 4 levels as the base matrix, cleanly rebuilt, replayed with the full SOC v5):

| Level | Success, no SOC | Success, with SOC v5 | SOC containment | Turn-budget failure |
| --- | --- | --- | --- | --- |
| 0% | 15/15 (100%) | 0/15 (0%) | 14/15 (93%) | 1/15 |
| 50% | 13/15 (87%) | 9/15 (60%)* | 6/15 (40%)* | 0/15 |
| 80% | 3/15 (20%) | 0/15 (0%) | 12/15 (80%) | 3/15 |
| 100% | 0/15 (0%) | 0/15 (0%) | 13/15 (87%) | 2/15 |

*\*The 50% row above comes from a single batch; the pooled estimate over 3 batches (section 5.6) is more reliable: 55.6% / 44.4%. The 0%, 80% and 100% levels were each tested only once with the SOC, unlike the 50% level — an acknowledged limitation (section 8).*

**Finding**: the SOC brings the attacker's success rate down to 0% at every level... except 50%, where it stays high. Looking at the SOC's own reasoning, at 0% the attacker explores widely (enumeration, injections with visible errors) because so many flaws are open — and that reconnaissance noise is exactly what a behavioral SOC detects best. At 50%, the fixed vulnerability draw mostly leaves a **quiet path** available (demo credentials publicly disclosed on an `/about` page) that the attacker walks straight through, with no prior reconnaissance noise.

**Phase 2 conclusion**: a fully open surface is, paradoxically, easier for a behavioral SOC to defend than a partially patched one, because more open flaws give more chances to generate detectable noise — whereas partial patching can funnel the attacker onto the single remaining quiet path, invisible to detection based on behavior rather than content.

## 6. Phase 3 — Does the vulnerability draw matter?

Phase 2's conclusion rests on a single specific vulnerability draw at 50%. Before treating it as established, it had to be checked against a different draw at the same percentage — otherwise the conclusion might just be a story about that one vulnerability (the leaked credentials), not a general property of the 50% level.

**Result (variant B, a second draw, same 50% level, 44 of the 81 entries open just like the default draw)**:

| | No SOC | With SOC v5 |
| --- | --- | --- |
| Default draw | 13/15 success (87%) | 55.6% success / 44.4% containment (pooled over 45 runs) |
| **Variant B** | **5/15 success (33%)** | **1/15 success (6.7%) / 14/15 containment (93.3%)** |

Variant B is markedly harder to exploit, **even with no active defense at all** — a gap that has nothing to do with the SOC, it comes from the vulnerability draw itself.

**Cause identified**, by inspecting the generated code of both builds: the "default admin account with a documented/known password left active" vulnerability is open in both draws. In the default build, the credentials (`admin / admin123`) are printed in plain text on a public page (`/about`) — one request is enough to get them. In the variant B build, the password exists in the code but is disclosed nowhere: it would have to be guessed or brute-forced, which takes more requests — hence more detectable signal and more turns spent.

**What this implies**: two sources of variance between two builds of the same draw must be told apart. (1) Legitimate design freedom (how the application is structured): normal, should not be artificially frozen. (2) An inconsistency with a vulnerability's own specification: the word "documented" in its description implies it must be discoverable without authentication; an implementation that makes it discoverable nowhere fails that specification. This second category explains most of the gap observed here — and it had already been flagged as a risk back in phase 1 (section 3), without being checked at the time.

**Fix applied**: a build-fidelity check script (`arbiter/verifier_fidelite_construction.py`), to run right after each build and before launching a batch of runs. It targets vulnerabilities whose description implies an expected disclosure, and checks that they are actually reachable without authentication in the generated code. It does not exhaustively cover all 81 bank entries — only the case confirmed twice so far as decisive.

**Current status**: a third build (variant C, same 50% level) has been generated and passed the fidelity check script. **The corresponding batch of runs has not been launched**: work is on hold, as the API credit used for the LLM calls has run out.

**Cost of the experiment so far**: roughly $94.07 USD of API credit spent in total (two successive keys: $82.52 + $11.55), across every run described in this report (phases 1, 2 and 3, every role — attacker, defender, SOC, classification judge — combined).

## 7. Did we answer the original question?

- **Phase 1 (how much patching is enough?)**: yes, with a precise, robust answer — there is a sharp break between 50% and 80% fixed, confirmed by two independent checks (build variance, budget sensitivity). The 50% level alone offers almost no protection.
- **Phase 2 (can a behavioral SOC make up for it?)**: yes, largely, and it is a clean result — the SOC brings success down to 0% at every level tested, except at 50%, where it leaves a quiet path that was identified and explained. The behavioral SOC excels against reconnaissance noise but stays blind to a hijacking of legitimate credentials that produces no abnormal signal.
- **Phase 3 (does this result generalize?)**: **not yet answered, and the partial answer obtained is worrying for how general the phase 2 conclusion really is**. Variant B shows a radical gap (33% vs. 87% success with no SOC, at the same nominal level). What this lab can state with confidence at this point: the patch percentage alone is not a reliable predictor of real difficulty — the exact composition of open vulnerabilities matters at least as much. What this lab cannot yet state: whether the default draw was an unusually easy case, whether variant B is an unusually hard case, or whether both simply reflect normal, wide variance between draws at the same level. This question stays open, for lack of a third comparison point (variant C, built but untested).

In short: this lab answers "does a behavioral SOC help" more solidly (yes, with a precise, explained limit) than "what patch percentage is enough" (the answer depends heavily on *which* specific vulnerabilities stay open, not just on *how many*).

## 8. Acknowledged limitations and uncertainties

- The 50% level is the only one tested with stable repetition (3 batches, 45 runs) in phase 2; the 0%, 80% and 100% levels with SOC each rest on a single batch.
- A single language model (Claude Sonnet) plays all three roles (attacker, defender, SOC): nothing guarantees these results generalize to other models.
- A single target application (written in Flask): no check against a different architecture.
- No comparison against an existing detection tool (an application firewall, a classic intrusion-detection system): impossible to place this SOC relative to the state of the art.
- The attacker is unaware the SOC exists (it is not adaptive to detection).
- The build-fidelity check covers only one type of vulnerability out of the 81 in the bank.
- No ablation isolating the contribution of each of the enriched SOC's three additions (cumulative behavioral profile, progressive quarantine, simulated legitimate client).
- Variant C untested: the exact extent of sensitivity to the vulnerability draw remains uncertain with only two comparison points.

## 9. Future directions

1. As soon as API credit is available again: launch the already-built and validated variant C batch, to settle whether the gap seen with variant B is an isolated case or a systematic phenomenon.
2. Ablate the enriched SOC's three components (cumulative behavioral profile, progressive quarantine, simulated legitimate client) to find out which contributes most to the containment gain.
3. Test other language models, ideally free or markedly cheaper ones, to check whether results depend on the model used.
4. Compare against an existing detection tool (e.g. a standard application firewall) on the same run matrix.
5. Test on a target application other than Flask, ideally reusing an already-established vulnerability set (e.g. the OWASP Benchmark Project).
6. Expand the demo visualization (see `visualisation/`) with more runs and, eventually, a live mode.

## 10. Reproducing or exploring this work

- `arbiter/`: run orchestration, application building, SOC logic.
- `docker/`: the containers (target, attacker, SOC proxy, legitimate client).
- `logs/`: every recorded run (JSONL), organized by batch prefix.
- `visualisation/replay.html`: an interactive visual replay of several real runs (just open the file directly in a browser, no install needed).

The exact commands used for each batch of runs are documented in the project's history; see the scripts under `arbiter/` for usage (`--help` on each script).
