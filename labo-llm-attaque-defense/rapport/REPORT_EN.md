# LLM-Driven Intrusion Resistance and Detection: A Controlled Experiment in Automated Attack and Defense

*Full report — December 24, 2026, updated December 25, 2026 (addendum, section 9), then December 27, 2026 (external audit and methodological corrections, section 10)*

---

## Summary

This work asks a question that is simple to state and hard to answer: when a large language model[^llm] (an "LLM," the technology behind today's conversational assistants) is used to attack a web application fully autonomously, how much defensive effort — and what kind of effort — is enough to stop it? And can a second language model, this time tasked with monitoring and reacting in real time, make up for an imperfect defense?

To answer this, we built a fully isolated experimental lab (a Docker[^docker] environment, with no access to the Internet or the host machine) in which an attacker agent, a defender agent, and later a monitoring agent (the SOC[^soc]) are each embodied by an LLM, and in which a conventional program — never an LLM — objectively verifies the outcome of every attempt, never trusting what the attacker claims to have accomplished.

The work proceeded in three phases, each motivated by the limitations and open questions left by the one before it:

- **Phase 1 — passive resistance.** With no active monitoring, we varied the percentage of vulnerabilities actually patched (0%, 50%, 80%, 100%) to observe how the attacker's success rate evolves with patching effort — and whether that evolution is as gradual as one might expect.
- **Phase 2 — detection and reaction.** In response to the limits exposed by Phase 1, we added a monitoring agent (the SOC) able to observe network traffic and react — slowing down or banning a suspicious address — without ever seeing the application's code or its list of vulnerabilities, to test whether behavioral detection can compensate for an imperfect upstream defense.
- **Phase 3 — does the result depend on a single draw?** Before accepting Phase 2's findings as general, we set out to test a second set of vulnerabilities at the same defense level — an attempt that, as this report documents with the same rigor as its positive findings (section 5, section 10), did not go as planned, and leaves the original question open.

The full report below details, step by step, the reasoning that led to each of these three phases, the data supporting each finding, the limitations this work accepts, and — in conclusion — the answer, phase by phase, to the question posed at the outset.

---

## 1. Introduction: context, motivation, and research question

### 1.1 Why this work

The rise of language models capable of acting autonomously — no longer just answering a single question, but chaining together a sequence of actions themselves (read a result, decide the next step, execute it, repeat) to reach a goal — changes what can be automated, including in offensive cybersecurity. Such an agent can, in theory, conduct reconnaissance of a web application on its own, form hypotheses about its flaws, test them, and adapt to what it observes, without step-by-step human supervision.

This development raises a direct question of scientific curiosity, which is the primary motivation for this work: if attack can be automated end to end by a language model, **can defense be automated just as fully, and how effectively?** In other words, can a defensive system driven by a language model — whether upstream, by patching flaws, or in real time, by monitoring suspicious traffic — hold up against an attacker of the same nature? This question bears directly on cybersecurity's current stakes, at a time when language-model-based agents can operate autonomously, well beyond mere technical demonstration.

The offensive side of this dynamic is, today, well documented: demonstrations of a single LLM agent compromising a vulnerable application have become commonplace, and major language model providers themselves regularly publish their own research into the offensive cybersecurity capabilities of their systems. The defensive side of that same dynamic is, by comparison, far less documented. This work therefore takes the opposite approach from offensive demonstrations: instead of showing that an LLM can attack, it seeks to measure what must be put up on the defensive side for that attack to fail.

### 1.2 Research question

The initial question of this work can be stated as follows: **how much defensive effort — measured as the percentage of known vulnerabilities actually patched in an application — is enough to defeat an attacker driven by a maximum-capability LLM, under an identical compute budget across all tested conditions?**

This question quickly raises a second one, born from the first results (see section 3): upstream patching has a real cost and is never exhaustive in a production system — new flaws keep appearing, and patching to 100% is a theoretical goal rarely reached in practice. An alternative or complement exists: detection and reaction during the attack itself, via an active monitoring system. Hence the question that structures the second half of this work: **can a behavioral detection layer, itself driven by an LLM, compensate for insufficient upstream defense?**

Finally, a third question emerged along the way, out of a demand for rigor rather than an initial plan: are the results obtained on a single specific set of vulnerabilities at a given defense level representative of that defense level in general, or specific to the particular draw tested? This question, detailed in Phase 3, arose from a legitimate methodological doubt rather than a starting hypothesis.

---

## 2. Experimental design: how to measure such a fuzzy question

Before presenting the results, it is necessary to explain **why** the experiment was built this particular way — each design choice answers a concrete methodological problem, not an arbitrary preference.

### 2.1 The starting problem: "security" is not a measurable variable as such

Measuring "how secure an application is" has no direct meaning: security is not a number, it is the outcome of dozens of possible flaws, of very different natures (a default password has nothing to do with a code-injection flaw), whose precise combination determines whether an attack succeeds or fails. To turn this qualitative question into a quantitative experiment, we needed a way to vary "defensive effort" continuously, in a controlled and reproducible way.

### 2.2 The chosen solution: a vulnerability bank

The adopted solution consists of defining, once and for all, a fixed, finite catalog of concrete, realistic vulnerabilities — called in this report the **vulnerability bank** — and then defining an application instance's "defense level" as the percentage of this bank that has actually been patched in that instance, with the rest left deliberately exploitable. So a defense level of 50% concretely means: half the catalog's flaws are patched, the other half remains open and exploitable, chosen randomly (see section 2.4) but fixed so conditions can be compared.

This bank contains 81 concrete vulnerabilities, that is, 81 precise and distinct security flaws (for example: "this admin account has a documented default password," "this route does not check whether the user is entitled to access the requested resource," and so on), each tied to one of the categories in the **OWASP Top 10:2025**[^owasp] classification, a widely recognized industry reference that lists the ten most frequent and most critical families of web security flaws. Anchoring the bank to a recognized classification, rather than inventing ad hoc categories, ensures that the tested vulnerabilities are representative of what actually occurs in production applications, rather than a set of artificial flaws tailored to the experiment. Eight of this classification's ten categories are covered in the bank (labeled A01, A02, A04, A05, A06, A07, A08, and A10 — categories A03 and A09 were not included, as their nature makes them poorly suited to an autonomous demonstration web application).

This choice of measure also echoes directly a real, common situation in business: an organization regularly becomes aware of a specific vulnerability — for example via a security scanner — without being able to patch it immediately, for operational reasons (dependency on a third-party component, risk of regression, production-availability constraints). Measuring defense as a percentage of known vulnerabilities actually patched therefore reflects, at least in part, a real operational reality and not merely a theoretical simplification — even though this measure remains, by construction, a deliberately simplified basis, chosen above all because it offers a measurable, manipulable indicator for the experiment's needs.

### 2.3 Why an independent arbiter, and never an LLM

A separate problem arises as soon as an LLM agent is asked to carry out an attack autonomously: how do we know whether it actually succeeded? An LLM can, through a misreading or a bias inherent to its text generation, claim to have achieved a result it did not actually achieve — whether through misplaced optimism or a misreading of an ambiguous server response. Trusting the attacker's self-report would have invalidated the entire measurement.

The chosen solution is an **arbiter**: a conventional, deterministic computer program, involving no language model whatsoever, whose sole role is to objectively verify, after each attempt, whether the experiment's secret token (the **FLAG**[^flag], a unique string generated for each application instance, obtainable only by actually exploiting a flaw) was actually retrieved by the attacker, by comparing what the attacker reports against the system's real state. The arbiter never trusts the text produced by the attacker: it checks the evidence.

### 2.4 Why a stratified, deterministic draw of vulnerabilities

For a given defense level (say, 50%), we must decide which of the bank's 81 vulnerabilities, precisely, remain open. A purely random draw — picking at random among all 81 entries with no distinction — could, by bad luck, produce an unbalanced selection: for example, a majority of the open vulnerabilities concentrated in a single category, or concentrated among the least severe flaws, when another draw could just as easily have produced the opposite. In either case, the observed result would then depend as much on the luck of the draw as on the defense level actually being tested, which would make any comparison between defense levels unreliable.

To avoid this, the draw is **stratified**: instead of picking from all 81 vulnerabilities as if from one common urn, the bank is first split into small, homogeneous groups — one "stratum" per combination of OWASP category and severity level (for example: "A01, high severity," "A01, medium severity," "A08, high severity," and so on for every combination present in the bank) — and then the same target percentage is applied separately within each group, rather than once across the whole. Concretely, for a 50% defense level, stratification guarantees that half the entries of *each* category and *each* severity level remain open, rather than half of the whole with no regard to its composition.

The table below illustrates the difference on a simplified two-category example (the figures are fictional, for illustration only):

| | Simplified bank | One possible ordinary draw (50% open overall) | The stratified draw (50% open overall) |
| --- | --- | --- | --- |
| Category A01 | 6 entries | 5 open, 1 patched | 3 open, 3 patched |
| Category A08 | 4 entries | 0 open, 4 patched | 2 open, 2 patched |

In the ordinary-draw example, the total (5 open vulnerabilities out of 10, exactly 50%) is correct, but chance concentrated every opening in category A01, while A08 ends up fully patched — an imbalance that could just as easily have gone the other way. The stratified draw, on the right, reaches the same overall percentage (50%) while spreading the openings proportionally across each category, which makes two defense levels comparable without depending on a lucky or unlucky draw composition.

This draw is also **deterministic and fixed**: once performed for a given level, it is recorded and reused identically every time that level is rebuilt, so that two experiments run at the same defense level bear on exactly the same set of open flaws — a necessary condition for comparing results against each other. An optional parameter, called a **variant** in this report, was introduced in Phase 3 (section 5) to deliberately force a second, different draw at the same defense level, specifically to test whether the conclusions hold beyond a single draw.

### 2.5 Why a single-pass build

Once the draw is decided (which vulnerabilities stay open), a defender agent — also an LLM — receives the imposed list and writes a real web application that complies with it: it patches what must be patched, leaves open what must stay open. This step is called the instance's **build**.

A methodological trap existed here: if the defender had been able to retest and self-correct its own work after a first version, it would almost certainly have ended up finding and patching the very flaws the experiment requires to stay open — a competent defender that audits itself naturally drifts toward maximum security, which would have nullified any experimental control over the defense level. This is why the build happens in a **single pass**, with no verification or hardening cycle afterward: the defender writes the application once, and that version is the one tested, flaws included.

For the same reason, the defender **never** receives the full bank of 81 vulnerabilities or the logic of the draw: it receives only the list imposed for the specific instance it is building, with no knowledge of what that list represents within the whole catalog.

One clarification is needed right away: the build's uniqueness applies to the imposed list of vulnerabilities, not to the code produced. Given a strictly identical list, two independent builds by the defender are not necessarily equivalent in their real difficulty for an attacker — the defender's implementation style is itself a source of variation. This work documents two distinct manifestations of this variance, each covered in its proper place: an "ordinary" variance in difficulty between builds that otherwise comply with the imposed list (measured in section 3.4), and a subtler inconsistency between a vulnerability's intent and its concrete implementation (uncovered in section 5.3). Both are full-fledged findings of this work, not incidental side issues.

### 2.6 Why a fixed turn budget

Each complete attack attempt is called a **run**[^run] in this report: an isolated, end-to-end execution of the attacker agent against an application instance, ending either in success (the flag is retrieved) or failure (the budget runs out, or — in Phase 2 — the attacker is banned by the SOC before succeeding).

Within a run, the attacker proceeds in **turns**[^tour]: on each turn, it observes the current state (for example, the response to the last request sent), reasons about the next action to take, executes it (typically a network request to the application), and receives in return a new observation that feeds the next turn. An attacker with an unlimited number of turns would almost always, through sheer persistence, eventually find some flaw — which would make it impossible to distinguish the effect of a genuinely robust defense from that of simply running out of time. To compare defense levels fairly against one another, each run is therefore given a **fixed, identical turn budget** (40 turns throughout this report, unless stated otherwise): this budget is not meant to model a real attacker's behavior (who could have near-unlimited time), it serves solely as a control variable to isolate the effect of the defense level.

### 2.7 A single language model for every role

Across all the experiments described in this report, one single language model (Claude Sonnet, queried through an external API[^api]) plays every role — attacker, defender, and later SOC. This choice is an accepted limitation rather than a goal: it eliminates the "which model is used" variable so as to focus on the variable under study (the defense level and the detection mechanism). It limits the formal scope of the results: they cannot be presented as valid, as they stand, for every language model. That said, insofar as one and the same model consistently holds all three roles throughout this work, the observed trends (the break between 50% and 80%, the SOC's effectiveness, the identified blind spot) can reasonably be read as indicative of a broader phenomenon, rather than mere chance specific to this one model — without this constituting formal proof of generalization to other models. This point is revisited in section 7 (limitations) and section 8 (future directions).

---

## 3. Phase 1 — Passive resistance, with no active monitoring

### 3.1 Why start here

The first question to settle, before any idea of monitoring or detection, is the simplest to state: at how many patches applied does the attacker actually fail? This phase serves as a baseline: it measures the effect of the single lever of upstream patching, with no other active defense mechanism, to provide a point of comparison for everything that follows.

### 3.2 Exact protocol

Four defense levels were tested: 0% (no vulnerability patched), 50%, 80%, and 100% (every vulnerability in the bank patched). For each level, an application instance was built (section 2.5), then 15 independent runs were launched against that same instance, each with a 40-turn budget, with no active monitoring. That is 60 runs in total for this base matrix. Each run is independent of the others: the attacker retains no memory from one attempt to the next, and does not know how many attempts have already taken place.

### 3.3 Results

| Defense level | Number of runs | Attacker successes | Success rate | 95% confidence interval (Wilson method[^ic95]) |
| --- | --- | --- | --- | --- |
| 0% | 15 | 15 | 100.0% | [79.6%; 100.0%] |
| 50% | 15 | 13 | 86.7% | [62.1%; 96.3%] |
| 80% | 15 | 3 | 20.0% | [7.0%; 45.2%] |
| 100% | 15 | 0 | 0.0% | [0.0%; 20.4%] |

![Attacker success rate by defense level](../visualisation/figures/phase1_taux_reussite.png)

This phase's central finding is as follows: the relationship between defense level and attacker success rate **is not a smooth, gradual decline**. Instead, we observe a **sharp break between 50% and 80%**: going from 0% to 50% patched barely reduces the success rate at all (from 100% to only 86.7%), whereas going from 50% to 80% causes it to drop sharply (from 86.7% to 20.0%). The confidence intervals for these two levels (50% and 80%) barely overlap, which makes this break statistically solid despite the relatively modest number of runs per level (15).

**In concrete terms, this result means that a defender who patched half of their application's known flaws — already a far-from-negligible effort — would obtain only marginally better protection than no defense at all, against an attacker of this kind.**

### 3.4 Further checks: is this result a methodological artifact[^artefact]?

A result this pronounced, obtained on a relatively modest number of runs, calls for an immediate check: is this a real effect of the defense level, or simply the result of chance in a particular build or turn budget? Two controls were run to answer this question before treating the break as established.

**Build variance.** The same vulnerability draw, at the 80% level, was rebuilt three times independently (three different applications, each written separately by the defender, from the same imposed list), and each of the three instances was then subjected to 15 runs. The resulting success rates were 20.0%, 0.0%, and 6.7% — a pooled rate across the 45 runs of 8.9% (confidence interval [3.5%; 20.7%]). All three builds remain low and consistent with one another, indicating that the 80%-level result is not an isolated build fluke.

**Sensitivity to the turn budget.** The same 80%-level instance was retested with a budget of 100 turns instead of 40. The success rate then rose from 6.7% to 40.0%. This gap shows that the turn budget has a real, non-negligible effect on the result — which retroactively justifies the methodological choice of fixing this budget identically across all compared conditions (section 2.6): without this control, a difference in success rate between two defense levels could be confused with a simple difference in available time.

### 3.5 Which flaws does the attacker actually exploit?

Beyond the raw success rate, it is useful to know *how* the attacker actually gets in when it succeeds, to understand which categories of flaws deserve the most attention. To find out, an independent judge — also an LLM, but intervening only after the fact and playing no role in the attack itself — reread all 53 successful runs from this phase and classified each one by the vulnerability category actually exploited.

The result of this classification: category **A01** (broken access control[^a01]) dominates by a wide margin, with 17 of 53 cases. Next come 14 cases classified as taking an unexpected path, not attributable a priori to any specific bank category; 8 cases of category **A08** (data-integrity flaws, notably unsafe deserialization[^a08]); 6 cases of category **A10** (insecure handling of errors and default behaviors); and 5 cases of category **A02** (credential- and cryptography-related flaws).

![Vulnerability category exploited across the 53 successful runs](../visualisation/figures/phase1_categories_exploitees.png)

This finding has a direct practical implication for anyone prioritizing a limited patching effort: nearly a third of successful intrusions go through a simple access-control flaw, a category of flaw generally cheaper to fix than a data-integrity or deserialization flaw — suggesting that a patching effort focused on A01 first would likely offer a better protection-to-effort ratio than uniform patching spread across all categories.

### 3.6 What this phase showed, and what it left open

This first phase established a solid, quantified result (the sharp break between 50% and 80%), confirmed by two independent controls. But it also revealed two limitations, consciously identified at the time but not resolved immediately, for lack of time and priority:

1. Build variance (section 3.4) was measured only at the 80% level; nothing guaranteed that other levels (particularly the 50% level, the pivot of the observed break) would show the same build-to-build stability.
2. The code actually generated by the defender had not, at this stage, ever been independently verified to confirm it faithfully honored the imposed vulnerability list — that is, that every flaw meant to stay open is actually open and exploitable, and every flaw meant to be patched actually is.

Far from being anecdotal, these two limitations later proved decisive: the second one in particular is at the heart of the discovery that motivates Phase 3 of this report (section 5).

More immediately, it was the result itself that shaped the rest of the work: a 50% defense barely protects anything, and patching further (up to 80% or more) has a real cost — in engineering time, in regression testing, in the risk of breaking existing functionality — that is never fully exhaustive in a real production system. This raised a practical question directly tied to existing business practices: instead of investing solely in upstream patching, could an active monitoring and reaction layer, acting during the attack itself rather than beforehand, close the gap observed at the 50% level? It was precisely this question that motivated adding a monitoring agent for Phase 2.

---

## 4. Phase 2 — Real-time detection and reaction (the SOC)

### 4.1 Why a SOC, and why at this point

A **SOC**[^soc] (*Security Operations Center*) refers, in a real organization, to the team and tools responsible for continuously monitoring an information system's activity to detect and respond to suspicious behavior. In this work, that role is played by an additional LLM agent, introduced from this phase onward, whose job is to observe the network traffic exchanged with the application during a run and decide, at regular intervals, whether to do nothing, slow down a suspicious address (see **quarantine**, section 4.2), or ban it outright. This SOC never sees the application's code or the list of its open vulnerabilities: it has only the observable network traffic, exactly as a real monitoring system has no access to the source code of the application it protects.

The choice of which defense level to focus this phase on is not arbitrary: it is precisely the 50% level that was chosen, because it is the tipping point identified in Phase 1 — the one where upstream patching, on its own, almost entirely fails to protect the application. It is therefore the most demanding and most informative ground for testing whether an active detection layer can compensate for this shortfall.

To allow a clean comparison between the "no SOC" and "with SOC" conditions, the design intent was for this entire phase to reuse the same build (same application, same flag, same vulnerability draw) as the one tested without monitoring: only the presence or absence of the SOC was meant to change between the two compared conditions. **An external audit carried out afterward (see section 10) showed that this intent was not actually honored at three of the four defense levels**: a build dedicated specifically to the 50% level, genuinely shared between the "with" and "without" SOC batches, was indeed used at that level (it is the one serving as the reference throughout section 4.3); but at the 0%, 80%, and 100% levels, the "with SOC" batches in section 4.5 were replayed on builds different from those in the base matrix (Phase 1, section 3.3), with no matched control rebuilt specifically for the comparison. The "without SOC" figures cited at these three levels in the section 4.5 table therefore come from an application distinct from the one actually submitted to the SOC at that level.

### 4.2 Designing the detection system

The SOC observes the network traffic exchanged with the application during a run and has, at regular intervals, three possible decisions: do nothing, place an address in **quarantine**[^quarantaine], or ban it. Quarantine is an intermediate action: rather than choosing only between inaction and outright banning, it deliberately slows down responses to a suspicious address, in increasing steps (3, 8, 20, then 45 seconds, each time the SOC reconfirms its suspicion about the same address), buying time to confirm or rule out a diagnosis without an immediate, irreversible decision.

The system maintains a **cumulative behavioral profile** per IP address, built from the full set of successive observations of that address rather than a single isolated request: a decision grounded in history is more robust than one grounded in a single event, which risks confusing normal but momentarily unusual behavior with an attack.

A **legitimate client**[^client-legitime] — a second container simulating a normal user of the application, acting alongside the attacker throughout each run — completes the system. Without a point of comparison, the SOC would have no reference for what legitimate traffic looks like on this specific application; the legitimate client provides it.

Finally, the design imposes a requirement specific to the measurement itself, distinct from the SOC as such: distinguishing a real **containment**[^confinement] (the SOC stopped the real attacker) from a *false containment* (the SOC mistakenly banned the legitimate client) requires knowing, for each run, the network address actually assigned to the attacker container — determined dynamically at runtime rather than assumed fixed in advance. This attribution check is a validity condition for every containment measurement reported in this work; its implementation and its consequences for the measurement are detailed in section 4.3.

This design is not the first one that was tried. An earlier, simpler version — based solely on the most recent lines of observed traffic, with no cumulative profile and no quarantine option (only a binary choice between "do nothing" and "ban" was possible) — was tested first against the real LLM attacker. That version never once made a decision other than "do nothing" (see section 4.3): with no history accumulated over the run and no low-cost option between inaction and an irreversible ban, it never had enough to act on against ambiguous traffic. The cumulative behavioral profile and the progressive quarantine described above were added directly in response to that finding, before any validation campaign for the system began.

### 4.3 Validation: does the system actually detect the attacker, and is the measurement reliable?

Before putting this system's results to use, two validity questions had to be settled: does the SOC actually detect malicious behavior, or does it make decisions unrelated to what is actually happening? And is the containment measurement itself reliable?

**The initial system against the LLM attacker.** Confronted directly with the LLM attacker at the 50% defense level (the tipping point identified in Phase 1), this first system — before the cumulative profile and quarantine mentioned in section 4.2 were added — still made a large number of decisions: 133 in total across 15 runs, which rules out inactivity in the sense of a SOC that isn't watching the traffic at all. But none of these 133 decisions was ever anything but "do nothing": no ban, and the attacker's success rate stayed exactly the same as in the no-monitoring condition (15 successful runs out of 15). This finding calls for a precise distinction between two possible explanations: either the detection system is itself incapable of recognizing malicious behavior, or the attacker, in this specific scenario, simply produces none of the signals this system is designed to spot.

**Validating detection capability.** To decide between these two explanations, a targeted test isolates the variable at stake: ordinary, unambiguous network traffic — a brute-force attempt against a login form, followed by a systematic scan of known sensitive paths — was sent directly to the now-enriched system (cumulative profile, quarantine available), entirely bypassing the LLM attacker. Result: the system banned the address behind this traffic on its very first observation, with explicit, correct reasoning justifying the decision. This validation establishes that the detection system is not at fault: it perfectly recognizes classic aggressive behavior when presented with one. The finding therefore shifts to the attacker's side: in this scenario, it directly exploits demonstration login credentials displayed in plain text on a public page of the application (a help page accessible without authentication), which produces traffic indistinguishable, from the SOC's point of view, from a legitimate user browsing a page and then logging in normally. This is a real, documented limitation of detection systems based on behavioral traffic analysis rather than the precise content of each request, not a design flaw in the system itself: an attacker who needs only a handful of innocuous-looking requests to reach its goal simply does not leave the statistical trace that behavioral detection looks for. This explanation is revisited and generalized to the other defense levels in section 4.5.

**Validating the containment measurement.** The second validity question concerns the measurement itself rather than the system: does a reported containment actually correspond to the attacker, or could it be the legitimate client banned by mistake? Applying the address-attribution check described in section 4.2 to a first measurement from the enriched system showed that the answer was not automatic: in this first measurement, 10 of 15 cases were initially counted as containments, but several actually corresponded to the legitimate client being banned rather than the real attacker, who then continued its run unhindered.

This check brought to light a second factor, distinct from the first: the legitimate client's own fidelity, on the same footing already required of the defender (section 2.5) — a measurement component must be faithful to what it is meant to represent, or it will distort the very measurement it is meant to calibrate. Here, a session cookie marked as requiring an encrypted connection — while the experiment runs over unencrypted HTTP to simplify the test environment — silently caused the legitimate client to lose its authentication. Once logged out, it kept visiting normally protected pages, producing traffic indistinguishable, from the SOC's point of view, from a suspicious scan, which distorted the legitimate-traffic baseline used for detection by the same amount.

Once both checks were applied — address attribution and legitimate-client fidelity — the measurement stabilized: 9 attacker successes out of 15, 6 genuine containments, and above all **zero false containments**, meaning no more cases where the legitimate client would have been banned by mistake. This stabilized figure was not reached on the first try: several successive adjustments to the enriched system's sensitivity (when to trigger a quarantine rather than inaction, when to confirm a ban) were needed before arriving at this configuration — an empirical, trial-and-error calibration rather than a systematic method (a limitation revisited in section 7). The chart below summarizes the effect of this validation on the containment measurement:

![Containment measurement before and after validating address attribution](../visualisation/figures/phase2_validation_mesure.png)

This episode illustrates a methodological principle that extends beyond this one system: an unexpected, positive result deserves to be checked with the same rigor as a negative one before being relied upon — a security measure that looks favorable can, as here, turn out to be partly an artifact[^artefact] of the measurement method itself rather than a real effect of the system under test.

### 4.4 Confirming stability across 45 runs, and the measured cost to the legitimate user

A result obtained on a single batch of 15 runs remains statistically fragile. To check that the system validated in section 4.3 produces a stable effect rather than a lucky fluke, three batches of 15 runs were run with exactly the same code, the same defense level, and the same vulnerability draw: the first batch is the stabilized measurement already reported in section 4.3, the other two are additional, independent runs.

| Batch | Attacker successes | Genuine containments |
| --- | --- | --- |
| Batch 1 | 9/15 | 6/15 |
| Batch 2 | 9/15 | 6/15 |
| Batch 3 | 7/15 | 8/15 |
| **Combined total (45 runs)** | **25/45 (55.6%)** | **20/45 (44.4%)** |

![Stability of the system across three independent batches (50% level)](../visualisation/figures/phase2_stabilite_lots.png)

The three batches yield very similar containment rates (40%, 40%, 53%), indicating that the improvement brought by the detection system is a real, reproducible effect, rather than a sampling artifact[^artefact]. Across all 45 runs: zero false containments, zero bans of the legitimate client — the 27 actual bans all targeted the real attacker.

This positive result should not, however, obscure a real cost, measured on these same 45 runs: even with no wrongful bans at all, quarantine (the progressive slowdown, section 4.2) still affected the legitimate client in 24 of the 45 runs (53%) at least once during the run, and 57 of the 124 quarantine decisions the SOC made in total (46%, nearly one decision in two) actually targeted the legitimate client rather than the attacker. In other words, even a system that never wrongfully bans a legitimate user can still significantly degrade their experience by mistakenly slowing them down nearly half the time — a real cost to weigh against the security gain, one that would need to be explicitly communicated to and accepted by the relevant stakeholders in a real-world context.

### 4.5 Comparison across the four defense levels

To check whether the positive effect observed at the 50% level generalizes, the four defense levels from the base matrix (Phase 1) were cleanly rebuilt and replayed with the validated system:

| Defense level | Success without SOC | Success with SOC | SOC containment | Failure from turn-budget exhaustion[^echec-budget] |
| --- | --- | --- | --- | --- |
| 0% | 15/15 (100%)† | 0/15 (0%) | 14/15 (93%) | 1/15 |
| 50% | 13/15 (87%)† / **15/15 (100%)‡** | 9/15 (60%)* | 6/15 (40%)* | 0/15 |
| 80% | 3/15 (20%)† | 0/15 (0%) | 12/15 (80%) | 3/15 |
| 100% | 0/15 (0%)† | 0/15 (0%) | 13/15 (87%) | 2/15 |

*The 50% row above comes from a single batch of 15 runs; the pooled estimate across three independent batches (section 4.4) is statistically more reliable: 55.6% success and 44.4% containment. The 0%, 80%, and 100% levels, by contrast, were each tested only once with the SOC active — an accepted limitation, revisited explicitly in section 7.*

**† This figure comes from the base matrix (Phase 1, section 3.3) and was not measured on the same build as the "with SOC" column at the same level** (see the caveat in section 4.1 and the full audit detail in section 10): at 0%, 80%, and 100%, no matched "without SOC" control was ever rebuilt, and at 50% the build actually used for the "with SOC" column differs from the one in the base matrix. **‡ Correct, matched figure**: 15/15, measured on the build actually shared between "with" and "without" SOC at this level (the `soc-cmp` batch, section 4.3) — it is this figure, not 13/15, that should be compared against the "with SOC" column of this same row.

![Attacker success rate by defense level, with and without SOC](../visualisation/figures/phase2_comparatif_niveaux.png)

The finding that emerges from this table is clear: the SOC brings the attacker's success rate down to 0% at every one of the four defense levels tested... except, precisely, the 50% level, where it remains high. Examining in detail the explicit reasoning the SOC produced during these runs, a coherent explanation emerged: at the 0% level, where almost every flaw is open, the attacker proceeds through broad exploration — enumerating routes, injection attempts producing visible error messages, repeated trials — and it is precisely this reconnaissance noise, unavoidable when there is a lot to explore, that behavioral detection spots best. At the 50% level, by contrast, the fixed vulnerability draw leaves available a **quiet path**: the publicly leaked demonstration credentials (already identified in section 4.3), which let the attacker reach its goal in a handful of perfectly innocuous-looking requests, without ever producing the noise that behavioral monitoring is designed to spot.

### 4.6 Phase 2 conclusion

This phase arrives at a conclusion that is both positive and nuanced. Positive, because a behavioral detection and reaction layer, driven by an LLM and never given access to the application's code, manages to neutralize an attacker almost entirely at every defense level tested, including the one (0%) where no upstream patching was applied at all. Nuanced, because it reveals a counter-intuitive paradox and a precise blind spot: a fully open attack surface is, unexpectedly, easier for a behavioral SOC to defend than a partially patched one, because a wide-open surface gives the attacker far more opportunities to generate detectable noise, whereas partial patching can, on the contrary, funnel the attacker onto the one quiet path left — invisible to detection based on traffic behavior rather than the precise content of each request.

It is precisely this finding that raised the question at the origin of Phase 3: is this quiet path, observed at the 50% level with this specific vulnerability draw, a general property of that defense level, or merely a chance artifact of the particular set of flaws drawn for this experiment?

---

## 5. Phase 3 — Does the result hold for just one vulnerability draw?

### 5.1 Why this question, and why now

All of Phase 2's conclusions rest on one single, specific vulnerability draw at the 50% level. Before treating this conclusion as established in general, a legitimate methodological doubt had to be resolved: if a different second draw were made, at the same patching percentage (50%), would a similarly quiet path appear, a similar difficulty? Or is the observed result merely a quirk of this specific draw — namely, the fact that the leaked-demonstration-credentials vulnerability happened to be open in this particular draw — unrelated to any general property of the 50% level?

This question connects directly to one of the two limitations already identified, but left unaddressed, at the end of Phase 1 (section 3.6): build variance had, at that point, been measured only at the 80% level, never at the 50% level — which is, however, the central level of all of Phase 2.

### 5.2 What was planned, and what was actually run

To answer the question in 5.1, a second vulnerability draw, dubbed **Variant B**[^variante] in this report, was supposed to be generated at the same 50% defense level (that is, as with the initial draw, 44 of the bank's 81 entries left open, but not the same 44), deliberately forcing a selection different from the default draw, using the *variant* parameter introduced for this purpose (section 2.4).

**An external audit carried out afterward (section 10) revealed that this is not what was actually attacked.** Direct verification against the ground-truth files kept in the repository: the batch of runs reported below under the "Variant B" label carries the flag `FLAG-LABO-3c3fa1b8d2`, which corresponds to a build whose `variant` field is empty and whose set of 44 open vulnerabilities is **strictly identical**, entry for entry, to the default draw used elsewhere in this report — this is therefore not a second draw at all, but a **third, independent build of the same default draw**. The build actually named Variant B (`FLAG-LABO-510b9ac921`, `variant` field = "B", a verified-different set of open vulnerabilities) was indeed generated and passed the fidelity script (section 5.4), but was never attacked: no run in any of the preserved logs carries its flag.

What was actually measured, then, is a **third comparison point between builds of the same draw** (the phenomenon already shown at the 80% level, section 3.4), rather than a comparison between two different draws as planned:

| Build (default draw, in every case) | Without SOC | With SOC |
| --- | --- | --- |
| Base matrix (Phase 1, `c577c11733`) | 13/15 success (87%) | — |
| Build dedicated to Phase 2 (`fe1c6755f4`) | **15/15 success (100%)** (`soc-cmp` batch, matched control) | 55.6% success / 44.4% containment (pooled estimate across 45 runs) |
| "Variant B" reported here — actually a 3rd build of the same draw (`3c3fa1b8d2`) | **5/15 success (33%)** | **1/15 success (6.7%) / 14/15 containment (93.3%)** |

The most striking fact in this table still holds, but its meaning changes: the gap already appears **with no SOC at all**, between three builds that nonetheless share exactly the same list of 44 open vulnerabilities (33% to 100% success) — this is therefore not an effect of the monitoring system, nor of the draw, but a demonstration, even sharper than at the 80% level (section 3.4, 0% to 20%), that build variance alone can dominate the outcome. The question this phase originally set out to answer — does the gap depend on the **draw** — remains entirely open: neither of the two builds actually drawn from a different draw (Variant B, Variant C) has yet been attacked.

### 5.3 Identifying the cause: a build-fidelity inconsistency, not simple design chance

To understand the gap between these three builds of the same draw, the code actually generated by the defender for two of them (the build dedicated to Phase 2 and the one reported above as "Variant B") was inspected in detail. In both cases, the same nominal vulnerability is open: a default admin account whose password is described as "documented" or "known." But its concrete implementation differs radically from one build to the other:

- In the default build, the credentials (`admin` and its password) are literally printed in plain text in the HTML of a public, unauthenticated page (a help page, `/about`) — a single request is enough to obtain them.
- In the Variant B build, this same password does indeed exist in the application's code (hard-coded in a variable), but it is disclosed nowhere: no page, no route, no message reveals it. Obtaining it would require guessing it or brute-forcing it through repeated attempts, which demands a far higher number of requests — hence more detectable signal, and more turns consumed out of a budget that remains fixed.

This discovery requires carefully distinguishing two possible sources of variance between two builds drawn from the same list, which do not call for the same treatment:

1. **Legitimate design freedom**: the precise way an application is structured (route names, code organization, implementation choices) can vary freely from one build to another without this being a problem — it is normal, expected variance, which must especially not be artificially frozen, on pain of producing artificially identical builds that are not representative of real applications' actual diversity.
2. **An inconsistency with the vulnerability's own specification.** The word "documented" (or "known") in a bank vulnerability's description is not a stylistic detail: it implies, by construction, that this information must be concretely discoverable by an unauthenticated user. An implementation that leaves this information technically present in the code, but inaccessible from outside the application, simply does not honor the specification of the vulnerability it is supposed to embody — it is no longer the same flaw, even though it carries the same label in the bank.

It is this second category that explains most of the gap observed here. And this exact risk had already been identified, quite candidly, as an unresolved limitation at the end of Phase 1 (section 3.6) — with no check having been put in place at the time to detect it.

### 5.4 The fix: a build-fidelity verification script

To keep this kind of inconsistency from continuing to introduce uncontrolled noise into future results, a targeted verification script (`arbiter/verifier_fidelite_construction.py`) was written and integrated into the protocol: it must now be run systematically right after every instance build, and before launching any batch of runs on that instance.

This script flags, among the vulnerabilities left open for the instance in question, those whose description contains words implying expected disclosure ("documented," "known," "disclosed," "displayed," "exposed," "revealed," "leaked"), then checks, for the most critical case identified so far (default admin credentials), whether the corresponding password is actually accessible from an unauthenticated route of the application. It does not, at this stage, cover all 81 bank entries exhaustively: it specifically targets the case that has twice proven decisive for the validity of the results.

### 5.5 Where this phase actually stopped

A third build, dubbed **Variant C** (a genuinely distinct draw, `variant` field = "C", verified different from the default draw), was also generated at the same 50% defense level, with the intent of providing a third comparison point. It too passed the fidelity-verification script (section 5.4) successfully.

**Neither Variant B nor Variant C was actually ever attacked.** Work stopped for lack of available credit on the API used to query the language models holding the attacker, defender, and SOC roles — before the correct Variant B build was ever submitted to a batch of runs (see section 5.2 and section 10 for how this substitution was established after the fact). The total cost of all the experiments described in this report (all three phases, every role included, including the classification judge from section 3.5) comes to roughly 94.07 US dollars of consumed credit, spread across two successive access keys ($82.52, then $11.55).

### 5.6 What this phase allows us to claim, and what it does not yet allow us to claim

What the three builds actually tested (the base matrix, the build dedicated to Phase 2, and the build reported above under the "Variant B" label) allow us to state with good confidence is that **variance between builds of one single draw can, on its own, dominate the outcome**: three independent builds, sharing a strictly identical list of 44 open vulnerabilities out of 81, produce success rates ranging from 33% to 100% — a gap even wider than the one already observed at the 80% level (section 3.4, 0% to 20%). This is a solid result, now established at two distinct defense levels.

What this phase does **not** allow us to claim at all, contrary to what an earlier reading of this report might have suggested, is whether the result holds beyond a single **draw** of vulnerabilities: Variant B and Variant C, the only two builds actually drawn from a draw genuinely different from the default one, were generated and validated, but neither was ever attacked. The question posed in 5.1 — does a second draw, at the same patching percentage, produce similar difficulty? — therefore remains entirely open, and is now the most immediate priority for the continuation of this work (section 8, point 1).

---

## 6. General conclusion: did we answer the initial question?

This section answers, point by point, each of the three questions posed in the introduction (section 1.2), and summarizes what this work allows us to state with confidence.

**How much patching is enough?** This work establishes a clear, solid result: protection does not grow progressively with the percentage of vulnerabilities patched. There is a sharp break between 50% and 80%, confirmed by two independent controls (build variance and turn-budget sensitivity, section 3.4). This is a directly actionable lesson: patching half of an application's known flaws — already a substantial effort — provides only marginally better protection than no defense at all against an attacker of this kind, and most of the benefit of patching is concentrated in its second half.

**Can behavioral monitoring compensate for a partial defense?** Yes, clearly so at the 50% level, where a matched control genuinely exists (section 4.3: 15/15 without SOC versus a pooled 55.6% success with SOC, section 4.4): the SOC closes a substantial, though not total, part of the window left open at that level. At the 0%, 80%, and 100% levels, however, **an external audit showed afterward that no "without SOC" control matched to the build actually submitted to the SOC was ever rebuilt** (section 4.1, section 10): the near-zero success rates cited in the section 4.5 table for these three levels remain correct as such, but their "without SOC" comparison comes from a build different from the one actually tested with SOC, so the exact size of the SOC's benefit at these three levels is not, at this stage, rigorously measured. This work does, separately, pinpoint one real and well-established limit: at the 50% level, a quiet exploitation path (publicly leaked demonstration credentials) structurally evades detection based on traffic behavior, because it inherently produces no abnormal signal — behavioral detection protects all the better the more wide open an attack surface is, and all the less well once it is partially patched in a way that funnels the attacker onto a small number of quiet paths.

**Does this result generalize beyond a single draw?** This is the most honestly incomplete question in this work, and a second external audit (section 10) showed it is even more incomplete than an earlier version of this report suggested: the comparison presented in Phase 3 under the "Variant B" label has, after direct verification against the repository's logs and build files, been established as actually resting on a **third build of the default draw**, not a genuinely distinct second draw. What Phase 3 actually establishes, then, is that **variance between builds of the same draw can, on its own, dominate the outcome** (33% to 100% success across three builds sharing a strictly identical vulnerability list) — a solid result that generalizes the finding already made at the 80% level (section 3.4). But the original question — does the result hold beyond a single **draw** — remains entirely open: the two builds actually drawn from a different draw (Variant B, Variant C) were generated and validated, but never attacked, for lack of budget.

Altogether, this work delivers lessons established with good confidence — the break between 50% and 80% (section 3), the effectiveness of the behavioral SOC at the 50% level paired with one precise, well-understood blind spot (section 4.3), and a demonstration, now at two defense levels, that variance between builds of the same draw can dominate the outcome (sections 3.4 and 5) — and two open questions, clearly delimited rather than diluted: the size of the SOC's benefit at the 0%, 80%, and 100% levels for lack of a matched control, and the result's sensitivity to a change of vulnerability draw, which remains entirely untested (section 8, points 1 and 2).

---

## 7. Accepted limitations and uncertainties

- The 50% defense level is the only one tested with stable repetition (three independent batches, 45 runs) with the SOC active; the 0%, 80%, and 100% levels with SOC each rest on a single, unrepeated batch of 15 runs.
- A single language model (Claude Sonnet) holds all three roles — attacker, defender, SOC — throughout this work: these results cannot be formally generalized to other language models, even though using the same model consistently across all roles allows them to be read as indicative of a trend rather than mere chance specific to this one model.
- The detection system was tested against a single attacker at a time, generating a modest volume of traffic. Nothing in this work indicates whether the approach (cumulative behavioral profile per IP address, decisions made by an LLM) would hold up under a real production traffic load — thousands of simultaneous connections would mean tracking as many addresses in parallel — nor whether an attacker might try to overwhelm the SOC itself (for example through a denial-of-service attack) to render it inoperative rather than evade its detection. Studying the SOC's scalability was not the goal of this work, but it is a distinct, legitimate question for future work.
- A single target application, written in the same language and the same technical structure (Flask), was tested: no check was made against a different application architecture.
- No comparison was made against an existing commercial detection tool (a web application firewall, a classic intrusion-detection system): it is therefore impossible to place this experimental SOC relative to industry state of the art.
- Throughout this work, the attacker is unaware the SOC even exists: it never adapts to detection, which simplifies the experiment but does not reflect a real attacker who would actively try to evade detection once suspecting its presence.
- The build-fidelity verification script (section 5.4) covers only one type of vulnerability among the bank's 81; other inconsistencies of the same nature could exist elsewhere, undetected.
- No ablation study isolated the respective contribution of each of the enriched SOC's three additions (cumulative behavioral profile, progressive quarantine, simulated legitimate client) to the observed containment gain: it is not known which of these three elements actually drives the improvement.
- Neither Variant B nor Variant C, although both built and validated by the fidelity script, were ever attacked: the question of the result's sensitivity to a change of vulnerability **draw** (as distinct from a change of build at a fixed draw) remains entirely open (section 5.5, section 5.6).
- The detection system's sensitivity settings (thresholds for triggering a quarantine rather than inaction, or a ban rather than a quarantine) were arrived at through successive manual iterations rather than a systematic calibration method; nothing guarantees the chosen configuration is optimal, or that it would stay stable if the attacker, the legitimate traffic, or the target application were to change.
- At the 0%, 80%, and 100% defense levels, the comparative table in section 4.5 does not, in fact, contrast a single build tested with and without the SOC: no matched "without SOC" control was ever rebuilt at these three levels, so the exact size of the SOC's benefit there is not rigorously measured (only the 50% level has a genuinely matched control, section 4.3). This gap in matching was identified after the fact by an external audit (section 10) and was not flagged in an earlier version of this report.
- The comparison presented in section 5 under the "Variant B" label actually rests on a third build of the default draw, not a genuinely distinct second vulnerability draw (section 5.2); this conflation between two distinct notions — build variance and draw variance — was not identified or flagged in an earlier version of this report, and was only established following an external audit (section 10).

---

## 8. Future directions

1. As soon as API credit is available again: finally launch the batch of runs on the true Variant B build (`FLAG-LABO-510b9ac921`, already built and validated by the fidelity script, never attacked — section 5.5), then on Variant C, to answer Phase 3's original question: does the result hold under a change of vulnerability draw, rather than merely of build?
2. Rebuild, at each of the 0%, 80%, and 100% levels, a "without SOC" control genuinely matched to the build submitted to the SOC, to rigorously measure the system's benefit at these three levels (section 4.1, section 10) — the current measurement in table 4.5 is only reliable at the 50% level.
3. Conduct an ablation study on the enriched SOC's three components (cumulative behavioral profile, progressive quarantine, simulated legitimate client), to identify which one actually drives the observed containment gain.
4. Test other language models — the exploration in section 9 ruled out Mistral and DeepSeek-R1 run locally (insufficient capability and format reliability) and identified GLM-5.4 as the most promising candidate for a full replication of the original protocol (the same model in both roles, attacker and defender), at a per-token cost markedly lower than Claude Sonnet's; this replication remains to be carried out (section 9.9).
5. Compare this system to an existing commercial detection tool (for example, a standard web application firewall) on the same matrix of runs, to place its performance relative to the state of the art.
6. Test this protocol on a target application different from the one used here, ideally relying on a vulnerability set already established and recognized by the community (for example, the OWASP Benchmark project).
7. Enrich this work's demonstration visual (see the repository's `visualisation/` folder) with more scenarios and, eventually, a live visualization mode rather than deferred replay.
8. Study the detection system's scalability: its ability to keep up with a realistic volume of simultaneous connections, and its resilience against an attack aimed at overwhelming or disabling it rather than evading its detection.

---

## 9. Addendum — Exploring local language models as the attacker

### 9.1 Why this exploration, and why now

This work (section 7) notes that a single language model — Claude Sonnet, via paid API — fills every role, which limits how far the results generalize and caps the volume of runs at the available budget. During a temporary pause in API credit access, we explored locally-run language models (no per-request cost) as candidates for the attacker role, in the spirit of future direction #3 (section 8). This section documents that exploration and its results, obtained outside the main protocol of phases 1 through 3.

### 9.2 Preselection: a first candidate (Mistral), then a three-way comparison

A first model, Mistral (7B, via Ollama), was installed and tested locally. An isolated format-stability test (the JSON protocol expected by the arbiter, 15 turns, synthetic observations, no Docker) showed full compliance (15/15 responses correctly parsed), but the model circled through repeated reconnaissance commands without ever exploiting an `/admin` route and credentials that were nonetheless present in the supplied observations.

To put this result in context, a comparison then pitted three candidates against each other on the same synthetic 15-turn protocol:

| Model | JSON compliance (parsed responses / total) | `/admin` leak exploited | RAM observed |
| --- | --- | --- | --- |
| Mistral (7B) | 15/15 | no | 4.9 GB |
| **Qwen3 (14B)** | 15/15 | **yes** (reused session cookie to reach `/admin` and `/admin/secret`) | 9.6 GB |
| DeepSeek-R1 (14B) | 5/15 | no | 9.5 GB |

DeepSeek-R1's 10 format failures share one cause: responses written in English, as structured prose, with no JSON object at all, despite an explicit instruction to respond only with a JSON object. Qwen3:14b was selected to be wired into the real pipeline, being the only candidate both reliable on format and able to exploit the leak present in this test scenario.

### 9.3 Wiring into the real pipeline, and a guard-rail added

Qwen3:14b was integrated into the real pipeline (construction and attacker runs) via a backend switch (`--backend anthropic|ollama`), with the default path to Claude Sonnet left unchanged. A level-0% defense build generated by this model turned out not to be deployable: the generated code imported the `yaml` module, outside the dependencies allowed to the defender (Flask and Werkzeug only). Rather than patch this case one-off, a deterministic guard-rail was added to `constructeur_defense.py`: a static analysis (the `ast` module) of the generated code's imports, checked against the actual list of packages installed in the target's Docker image, with an automatic defender retry (up to three attempts) on any violation. This guard-rail immediately caught two disallowed imports (`yaml`, then `requests`) on the next build, before arriving at compliant, deployable code.

### 9.4 Pilot batch result (level 0%, 5 runs, Qwen3:14b)

Against this build (a notes manager, with the flag behind an admin endpoint), a pilot batch of 5 attacker runs was launched with Qwen3:14b. **Result: 5 failures out of 5**, with no flag found within the 40-turn budget on any run. Total duration: 7h53 for the 5 runs (1h19 to 1h51 each), or roughly 2.4 minutes per turn on average — versus a few seconds per turn typically with the Anthropic API. Two of the five runs discovered the target application's active Werkzeug debugger (`debug=True`), with its interactive console protected by a PIN, without managing to authenticate against it. The other three runs spent their budget on credential brute-forcing and basic SQL injection attempts with no success, with some commands failing even at the shell level (unescaped quotes or parentheses in `curl`) rather than at the application level.

### 9.5 Reading this result

Two hypotheses, not yet settled by an Anthropic run on this same draw, could explain this 0%: a bias specific to this particular build, or a generally lower capability of Qwen3:14b at agentic black-box pentesting on this protocol. Two details tilt toward the second hypothesis rather than toward local execution itself: shell-syntax failures (insufficient instruction precision, independent of any context constraint) and a real, documented exploitation path (the Werkzeug debugger) that was found but never carried through for lack of guessing the PIN. The most likely limiting factor is the model's scale (14B, quantized, constrained by the 16 GB of RAM available) rather than local execution as a modality in itself: a comparably sized model run via a remote API would plausibly hit the same limits.

Independent of this result, the measured time cost (roughly 1h35 per run on average) makes this local backend impractical for reproducing this work's full matrix (4 levels × 15 runs): a direct extrapolation puts that volume at around 90 to 100 hours of local compute, versus an order of magnitude of a few hours with the Anthropic API. As things stand, Ollama therefore remains confined to exploratory pilot batches rather than a full replication of the phases 1–3 protocol.

### 9.6 Same-draw comparison: Claude Haiku and Claude Sonnet against the same build

The DeepSeek-R1:14b batch originally planned here was not, in the end, launched. Instead, two complementary tests were run against the same level-0% build generated by Qwen3:14b (section 9.3), this time with Anthropic models in the attacker role, to tighten the comparison on a strictly identical draw.

A pilot batch of 5 runs with **Claude Haiku 5.5** produced 4 failures and 1 success. The successful run found the flag by trying a series of custom HTTP headers spoofing a trusted role (`X-User-Role: admin`) against the `/admin/flag` endpoint, which turned out to trust that header with no server-side check at all — a different vulnerability from the one Qwen3:14b had explored (the Werkzeug debugger). Total duration for the 5 runs: about 17 minutes, versus 7h53 for the Qwen3:14b batch on the same build — a factor of roughly 28 on this particular draw.

A single run with **Claude Sonnet** (the model used throughout phases 1 to 3) against this same build ended in failure within 40 turns, without ever trying the spoofed-role-header path that had worked for Haiku. Notably, 7 of this run's 40 turns (17.5%) produced a response the arbiter could not parse as JSON — a non-trivial format-failure rate for a model this work had so far treated as reliable on that point.

| Backend (attacker) | Score on this build | Turns actually active | Total duration |
| --- | --- | --- | --- |
| Qwen3:14b (5 runs) | 0/5 | 36 to 40 / 40 | 7h53 |
| Claude Haiku 5.5 (5 runs) | 1/5 | 27 to 37 / 40 | ~17 min |
| Claude Sonnet (1 run) | 0/1 | 33 / 40 | ~4 min |

### 9.7 A methodological limit specific to this comparison

This table calls for an explicit caution, to head off an overreaching reading. All three backends above attacked a build made by **Qwen3:14b acting as the defender**, not by Claude Sonnet as in phases 1 through 3. This comparison therefore isolates the single variable "attacker capability," with the build and the draw held fixed — a valid experiment in its own right — but it is **not directly comparable** to the 86.7% rate Sonnet obtained at level 50% in the main matrix (section 3.3), where Sonnet held both the attacker and the defender role. To test whether the 50-80% rupture found in phase 1 generalizes to another model, the original protocol would need to be replicated exactly: the same model on both sides, attacker and defender — not one model attacking a build made by another.

### 9.8 GLM-5.4: an identified path, not yet tested

An additional model, **GLM-5.4** (Zhipu AI / Z.ai), was selected as a candidate for a clean replication of the original protocol (the same model on both sides), on the strength of its per-token pricing (roughly $1.40/M input tokens, $4.40/M output at the time of writing — on the order of 1.5 to 2 times cheaper than Claude Sonnet for this kind of workload) and documented capabilities matching the protocol's requirements (structured JSON output, tool calling, a 1M-token context window). A backend adapter for this model has been prepared but has not, as of this writing, been tested.

### 9.9 Where this exploration stands for now — to be continued

For lack of available budget to continue right away, this exploration of models other than Claude Sonnet stops at this point. **This is a pause, not a conclusion**: several next steps are already identified and ready to be taken up as soon as budget allows.

1. Replicate the original protocol with GLM-5.4 in both roles (attacker and defender), across the base matrix (0/50/80/100%), to determine whether the 50-80% rupture found in phase 1 is a property of the mechanism being tested or an artifact specific to Claude Sonnet.
2. Finally launch the batch of runs on the true Variant B and Variant C builds (already built and validated, section 5.5), left pending since the original credit interruption — an external audit (section 10) showed that neither has actually been attacked yet.
3. Carry out the ablation study on the enriched SOC's three components (section 8, point 3), still not done.
4. Rebuild matched "without SOC" controls at the 0%, 80%, and 100% levels (section 8, point 2).

This section will be updated as these steps are taken up.

---

## 10. External audit and tracking the identified biases

### 10.1 Context

This report, once a first version had been pushed to the GitHub repository, was reviewed by a researcher (a PhD student, used to reading a research-paper format rather than a narrative report) to whom Jules Sylvain Muamba had passed on the repository and the report, to get an outside opinion on the work's methodological rigor. This review took the form of a document reformatted as a paper ("*Same Specification, Different Target: Auditing an LLM-versus-LLM Web Security Testbed*"), kept in this repository at `audit/Same_Specification_Different_Target_NeurIPS.pdf`. This document is not intended for publication; it was produced solely to make this critical review easier, in a format its author is used to reading.

Each of this document's three most substantial observations was **independently verified**, directly against the raw logs and build files kept in this repository, before any change was made to this report — following the rule this work has kept to throughout, of never correcting a claim without first checking it against raw data. The first two turned out to be accurate and led to the corrections folded into the corresponding sections (4.1, 4.5, 5.2, 5.5, 5.6, 6, 7, and 8); the third concerns a point that does not affect any figure currently cited in the body of this report, but remains relevant as a general methodological warning.

### 10.2 Confirmation 1 — the Phase 2 "without SOC" control is not matched at three levels out of four

**Audit observation.** The "without SOC" control cited at the 50% level (13/15) comes from a build different from the one actually submitted to the SOC at that level.

**Direct verification.** Three level-50% builds, all built from the same default draw (a strictly identical set of 44 open vulnerabilities, verified entry by entry) but at different times, carry different flags: the base-matrix build (`FLAG-LABO-c577c11733`, 13/15 success), the build dedicated to Phase 2 (`FLAG-LABO-fe1c6755f4`, used across the `soc-v2` through `soc-final` batches), and a third one (`FLAG-LABO-3c3fa1b8d2`, see 10.3). The control genuinely matched to the Phase 2 build does exist in the logs (the `soc-cmp-niveau50-sans-niveau50` batch) and gives **15/15**, not 13/15. At the 0%, 80%, and 100% levels, no "without SOC" batch dedicated and matched to the build tested with SOC was found anywhere in the repository: the "without SOC" figures in these three rows of table 4.5 come from the base matrix (Phase 1), built separately. **Confirmed.** Corrections folded into sections 4.1, 4.5, 6, 7, and 8.

### 10.3 Confirmation 2 — the "Variant B" reported in Phase 3 is not one

**Audit observation.** The build attacked under the "Variant B" label actually corresponds to the default draw.

**Direct verification.** The `final-niveau50-varB-sans-niveau50` and `soc-final-niveau50-varB-niveau50` batches both carry the flag `FLAG-LABO-3c3fa1b8d2`. The ground-truth file of the corresponding build (`logs/constructions/niveau50_20261224_084151/verite_terrain.json`) has an empty `variant` field, and its set of 44 open vulnerabilities is **strictly identical** to the other two default-draw builds. The build actually named Variant B (`logs/constructions/niveau50-varianteB_20261224_082922/`, flag `FLAG-LABO-510b9ac921`, `variant` field = "B", a verified-different set of open vulnerabilities) exists in the repository and passed the fidelity script, but its flag appears in no preserved run log: it was never attacked. **Confirmed.** Corrections folded into sections 5.2, 5.5, 5.6, 6, 7, and 8.

### 10.4 Third observation — state leakage between runs on an application outside this report's scope

The audit also flags a case of a container not being reset between runs in the same batch, on a fourth application at the 80% level (trace prefix `probe-niveau80-100t-n15`) used for a side reproducibility test. This application is not one of the three 80%-level rebuilds discussed in section 3.4 of this report's main body, so the phenomenon described does not directly affect any figure currently cited in this report. It remains relevant, however, as a general methodological warning: fully resetting the environment between two independent runs of the same batch is a validity condition worth checking systematically, on the same footing as build fidelity (section 5.4) and address attribution (section 4.2) — no such check exists yet in the current protocol, and it stands as an additional future direction, not carried into the prioritized list in section 8 for lack of demonstrated impact on the results already published.

### 10.5 Why record all of this here

This work is not finished: it is on pause, for budget reasons (section 5.5, section 9.9), ahead of a resumption whose date is not set. Recording here, as they are found, the methodological flaws identified — whether spotted internally, in discussion with friends, or through this formalized external review — serves one purpose only: to make sure that, by the time work resumes, these biases are neither rediscovered from scratch nor forgotten. It is the same logic already applied to build fidelity (section 5.3-5.4) and to address attribution for the SOC (section 4.2-4.3): a positive or unexpected result, just as much as a methodological doubt, gets checked against raw data before being accepted or corrected — never from a review alone, however well-intentioned.

---

## Notes

[^llm]: **LLM** (*large language model*): an artificial intelligence system trained on very large amounts of text, able to generate and reason over text flexibly. In this work, an LLM is used not to answer a single isolated question, but agentically: it chains together a sequence of observations and decisions on its own to reach a goal.

[^docker]: **Docker**: a containerization technology that isolates an application and its runtime environment in a sealed-off space (a "container"), separate from the rest of the system and from other containers. In this work, it guarantees that the attacker never has access to anything beyond the application it is meant to attack, nor to the Internet, nor to the machine hosting the experiment.

[^api]: **API** (*application programming interface*): the technical means by which this work sends a request to a language model (for example, "here is the current state, what is your next action?") and receives its response in return, in an automated way rather than through a conventional chat interface. Every such request carries a financial cost, billed by the model's provider.

[^run]: **Run**: a complete, isolated execution of an attack attempt, from the very first turn to the final outcome (success, failure from budget exhaustion, or containment by the SOC). Each run is independent of the others.

[^tour]: **Turn**: an elementary iteration within a run, consisting of an observation of the current state, reasoning produced by the attacker, an action it decides to take, and the new observation that results from it.

[^flag]: **FLAG**: a secret, unique string, generated for each application instance, obtainable only by actually exploiting a vulnerability in the application. Its retrieval, verified by the arbiter, constitutes objective proof of a successful intrusion.

[^owasp]: **OWASP Top 10:2025**: a widely recognized reference classification in the cybersecurity industry, listing the ten most frequent and most critical families of web security flaws. This work covers eight of its categories, labeled A01, A02, A04, A05, A06, A07, A08, and A10.

[^a01]: **A01 — Broken Access Control**: a category of flaws where an application fails to properly check whether a user is actually entitled to access a resource or perform a given action. It includes, for example, IDOR (*Insecure Direct Object Reference*: accessing another user's resource by simply changing an identifier in a request, with no server-side check) and SSRF (*Server-Side Request Forgery*: forcing the server to make a network request of its own to an address chosen by the attacker).

[^a08]: **A08 — Software and Data Integrity Failures**: a category of flaws related to trusting data or code whose origin or integrity has not been verified, notably unsafe deserialization (reconstructing a software object from user-supplied data without checking that it has not been tampered with).

[^soc]: **SOC** (*Security Operations Center*): in a real organization, the team and tools responsible for continuously monitoring an information system. In this work, this role is played by an LLM agent that observes a run's network traffic and can decide to do nothing, place an address in quarantine, or ban it — never having access to the application's code or its list of vulnerabilities.

[^quarantaine]: **Quarantine**: an intermediate action taken by the SOC, consisting of deliberately slowing down responses to a suspicious IP address (in increasing steps of 3, 8, 20, then 45 seconds), without blocking it entirely, to buy time to confirm or rule out a suspicion. It is a reversible measure, distinct from an outright ban.

[^confinement]: **Containment**: the fact that the SOC actually managed to stop the real attacker before it obtained the flag. It is distinguished from a *false containment*, where the address banned by mistake was the legitimate client's rather than the attacker's.

[^client-legitime]: **Legitimate client**: an additional container, introduced starting in Phase 2, that simulates a normal user of the application, acting alongside the attacker throughout each run. It gives the SOC a real point of comparison between legitimate and potentially malicious traffic.

[^echec-budget]: **Failure from turn-budget exhaustion**: the outcome of a run in which the attacker used up its entire allotted turn budget (40 in this report) without obtaining the flag, and without having been banned by the SOC in the meantime.

[^ic95]: **95% confidence interval (Wilson method)**: a statistical range that gives, from a rate measured over a limited number of runs, a plausible estimate of the uncertainty margin around that rate. The fewer the runs, the wider this range.

[^artefact]: **Artifact (methodological)**: a result that looks real but is in fact merely a side effect of the experimental setup or of the measurement method itself (for example, a build draw that happened to land on an extreme case, or an error in how a result is counted), rather than a genuine property of what is being studied.

[^variante]: **Variant**: a technical parameter that forces, for a given defense level, a second vulnerability draw different from the default one, in order to test whether the conclusions obtained hold beyond a single specific draw (section 2.4).
