# ScamShield AI — Phase 1: Problem Validation and Success Metrics

Status: DRAFT for the student to review and own. Last updated 2026-12-24.
Convention: **[Verified]** = found on an official or primary page during research (still re-check before citing). **[Secondary]** = news/blog/vendor claim. **[Hypothesis]** = must be tested by us. **[Proposal]** = a number I suggest; the student decides.

## 1. Problem and users

**Problem.** Non-technical users cannot easily tell whether a message, link or UPI request is a scam, or what to do next.

**Users (all [Hypothesis] until we talk to real people):**
| Persona | Situation | What they need |
|---|---|---|
| Parent (non-technical, Hindi/Hinglish) | Gets a "KYC expired" SMS or a "police" video call | A yes/no/unsure answer in their language and one clear next step |
| Student | Gets an internship offer asking for a "registration fee" | Reasons the offer looks fake, plus how to verify the company |
| (Phase 2) Analyst | Reviews flagged submissions | Out of MVP scope |

**To do before Phase 2:** talk to at least 5 people from the first two rows. Ask what they do today when unsure, what they would trust, and which language they read. Without this, the persona table is a guess.

## 2. What exists already, and what is left for us

| Alternative | What it does (from sources) | Gap relevant to us |
|---|---|---|
| Truecaller Scam Checker (launched in India) | Free tool to check numbers, links and messages against Truecaller's systems and community reports [Secondary: TechRepublic] | It already checks "is this suspicious". Our edge cannot be the verdict alone. |
| Truecaller SMS fraud protection | ML flags fraudulent SMS and disables links; says processing stays on device [Secondary] | Warning-style output; I found no evidence it explains why in plain language. Check this yourself. |
| Google Messages Scam Detection | On-device, non-contacts only, on by default; Google says it may not catch every scam [Verified: Google support page]. India rollout status unclear in my sources. | Message-app feature, not a place to paste a screenshot or ask "what should I do". |
| Google Safe Browsing | URL reputation only | Does not read message text. |
| cybercrime.gov.in, 1930, Chakshu (Sanchar Saathi) | Reporting channels, not triage tools (see section 5) | They act after you know it is a scam. |
| Bank / government advisories | Static awareness text | Not tied to the specific message in front of the user. |

**Honest challenge.** Truecaller already offers message and link checking, so "ScamShield checks scams" is not a contribution. The defensible hypotheses are:

- **H1** Evidence-grounded explanations (each claim traceable to a quoted span or URL feature) are understood better by non-technical users than a bare verdict.
- **H2** India-specific scam types (internship fee, UPI collect-request, KYC, digital arrest) and Hinglish are handled better than a generic English spam filter.
- **H3** Abstaining ("insufficient information") on unclear input is safer than forcing a guess, and users prefer it to a wrong confident answer.
- **H4** Concrete next steps (including correct reporting channels) change what users say they would do.

Each one needs an experiment. H2 can be tested on our own test set. H1 and H4 need the user study. H3 needs the abstention metrics below.

## 3. Evidence for the problem

- **Digital arrest.** I4C issued a public advisory in October 2024 saying CBI, police, customs, ED or judges do not arrest people over video calls [Secondary: Deccan Herald, Udayavani; locate the original I4C advisory]. Reported 2024 loss figures differ by source (about INR 1,918 to 1,935 crore) [Secondary]. The PIB release notes NCRB does not keep separate digital-arrest data [Verified: PIB PRID 2114750; confirm wording]. **Cite ranges and sources; do not quote one number as fact.**
- **Fake internship/job fee fraud.** My search found **no source**. This is an evidence gap. Options: find an official advisory, cite a published study, or run a small survey among your peers. Do not claim prevalence without one.

## 4. Success metrics (all [Proposal]; revise after first baseline)

"Good enough" must be defined before building. Accuracy is a poor headline metric on imbalanced data (a model that says "not scam" to everything scores high when scams are rare), so these are the primary metrics:

| ID | Metric | Where measured | Proposed target |
|---|---|---|---|
| M1 | False-positive rate on **hard negatives** (genuine bank OTP, delivery, KYC reminders, real offer letters) | Dedicated hard-negative set | Upper 95% bound ≤ 3% |
| M2 | Recall on scam classes at the threshold chosen for M1 | Held-out test set, per class | ≥ 0.85 for each of the 4 to 5 classes; report each class, not only the average |
| M3 | Per-class precision, recall, F1; macro-F1; PR-AUC | Test set | Must beat TF-IDF + LR baseline on rare classes |
| M4 | Calibration (ECE, reliability curve) | Test set | Report; target ECE ≤ 0.10 (rough, will adjust) |
| M5 | Abstention rate and accuracy on non-abstained items | Test set | Report the trade-off curve; choose an operating point and justify it |
| M6 | Explanation faithfulness: share of explanation claims that map to a recorded evidence item | All outputs, plus manual audit of a sample | 100% by construction (template explanations); audit to confirm |
| M7 | Latency, p95, CPU laptop, no network calls | Local benchmark | < 2 s for text; report separately when URL lookups are on |
| M8 | User study (10 to 20 people): task success, comprehension of the explanation, stated trust | Study | Descriptive only; confidence intervals will be very wide |

**Why these sample sizes matter (computed, Wilson / exact binomial):**
- A recall of 0.90 measured on 30 scam examples has a 95% interval of about 0.74 to 0.97; on 50, about 0.79 to 0.96; on 100, about 0.83 to 0.95.
- To claim a false-positive rate of at most 2% at 95% confidence with **zero errors**, you need about 150 hard negatives; for 1%, about 300.

So a per-class test set of ~50 positives gives you a wide, honest interval, and your report must say so instead of quoting a single number.

**Cost asymmetry [Hypothesis].** A missed scam can cost a victim money. A false alarm on a genuine bank alert erodes trust and may make users ignore the tool. Which is worse is a judgment call; write your reasoning and choose the threshold from a validation set, not by looking at the test set.

**Baseline the model must beat:** (1) rules only, (2) TF-IDF + logistic regression. If gradient boosting or anything heavier does not beat these on M1/M2/M3, say so; that is a result, not a failure.

## 5. Reporting channels to show in "recommended actions"

- Money already lost: call **1930** or report at **cybercrime.gov.in** [Verified: DoT notice, Kerala Police, Ministry of Finance page via search].
- Suspicious call/SMS/WhatsApp that has not caused a loss: **Chakshu** on the Sanchar Saathi portal [Verified via Factly explainer and news; confirm on sancharsaathi.gov.in].
- One source says to file on the portal within 24 hours using the acknowledgement number; this is single-source and **unverified**.

Implementation rule: store these in one config file with a `last_verified` date. Open each portal yourself before the demo and update it. Do not hard-code them in templates.

## 6. Data reality check (details belong to Phase 2)

Candidates surfaced in search (provenance and licences NOT yet checked):
- Hinglish & English Financial Scam/Fraud Text Dataset (Hugging Face): the Hinglish part is tiny (35 scam, 28 benign) and written by the author, so it is synthetic.
- ScamShield-IN (Hugging Face): fraud-type labels with explanations; contents looked noisy.
- Shade63 scam-classification-multiclass (Hugging Face): roughly 14,000 rows, labelled machine-generated; no validation described.
- Hindi Spam SMS (IEEE DataPort, NIT Silchar): about 3,894 messages, mostly Hindi, spam vs ham only.
- Agarwal et al., IMC 2025 smishing dataset: from public user reports, not India-specific.

Takeaway: I found no large, peer-reviewed, real-world Hinglish smishing corpus. Expect to hand-label a core set yourself, and treat generated data as a clearly flagged supplement, never as test data.

## 7. Risks, open items, and what to verify yourself

1. **Name collision.** A Hugging Face dataset called "ScamShield-IN" appeared in results. I also recall a government anti-scam app named ScamShield in another country, but I have not verified that here. Check before using the name in public material.
2. **Fifth Phase-0 question is still open:** team size, faculty guide, and whether your university requires ethics or consent approval for donated messages and a user study.
3. **Fake internship prevalence** has no source yet.
4. **Competitor claims** (Truecaller, Google) come from press and vendors. Test the real products on a small sample yourself if their terms allow, and record what you did.
5. **Digital arrest figures** vary by source; use a range and cite each.
6. Reporting-channel details must be re-verified on the official portals before the demo.

## 8. Phase 1 exit checklist
- [ ] Interview at least 5 target users (parent/student)
- [ ] Review and edit the metric targets in section 4
- [ ] Decide the 4 to 5 scam classes
- [ ] Find a source for internship-fee fraud, or plan a small survey
- [ ] Answer the team and ethics questions
