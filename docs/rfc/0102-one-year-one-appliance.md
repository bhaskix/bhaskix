# RFC 0102: One year, one appliance

| | |
|---|---|
| **Status** | ⬜ **Draft 2026-12-25 — for the project lead to decide.** It changes documents and order, not code. [vision.md](../vision.md) and [roadmap.md](../roadmap.md) are unchanged until it is accepted. Five questions for the lead are at the end |
| **Author(s)** | Tarun Kumar Kushwaha |
| **Subsystem** | governance: the vision and the roadmap |
| **Milestone** | after the first release; reorders Phase 3, defers Phases 4 and 5 |
| **Depends on** | [RFC 0091](0091-a-boot-its-owner-signed.md) (signing), [RFC 0100](0100-an-update-that-cannot-go-back.md) (update), [RFC 0101](0101-a-log-that-cannot-be-quietly-edited.md) (audit), [RFC 0033](0033-what-a-hosted-process-is.md) (hosted processes) |

---

## Summary

For the twelve months after this is accepted, Bhaskix builds one thing: **a small server that boots
only what its owner signed, runs one Linux service that cannot reach the rest of the machine, updates
without going backwards, and keeps a record of who was given what.** Everything that does not serve
that waits. The year is judged by whether somebody outside the project runs it.

## Motivation

**The aim is wider than the project.** The vision names cloud, virtualization, cybersecurity, edge
and autonomous operation, and the roadmap ends in five editions. Measured on 2026-12-25, the project
is 1,290 commits under one author's name.

**What is missing is people, not features.** Phase 0's review by two people who did not write the
design is unmet since Phase 0. The vision says success means surviving the departure of any one
contributor; today it would not. More features make both harder.

**The appliance is what the finished work already points at**, and each part is close:

| Part | Today | What is missing |
|---|---|---|
| Signed boot | The native loader checks a signed set and refuses a bad one, on QEMU | The owner's keys (the ceremony) and a run on real hardware |
| Update | Two slots, fallback, and a TPM counter that refuses an older set | The service that fetches and installs one |
| Audit | A chained log on the disk, with a checker | The chain's head kept off the machine; log rotation |
| One Linux service | An unmodified static Go web server answers in its own domain | Memory of ended programs is never freed, so a machine that starts programs runs out |
| Hardware | One Lenovo SR550 boots to the shell and has answered a ping | No disk it can use, no DHCP lease and no TCP there yet |

If nothing is done, Phase 3's eleven rows proceed in parallel and none reaches a user.

## Design

### Who it is for

Somebody who has to put one small service on a machine they cannot watch, and needs to show
afterwards what ran on it: a teaching laboratory, a security research group, a small public office.
**This is a hypothesis.** Nobody has been asked. Milestone Y1 exists to ask them first.

### Proposed text for `vision.md`

**Replacing the first two paragraphs of *Vision*:**

> To build an open-source operating system, from India, whose security can be checked rather than
> trusted: every program holds only the authority it was given, and the machine can show what it
> booted and what it did.
>
> Bhaskix is not a Linux distribution. It has its own kernel, and it runs Linux programs through an
> adapter outside that kernel, where they hold no more than any other program.

**A new section after *Mission*:**

> ## The aim for the next year
>
> *Adopted <date>, reviewed <date + 12 months>.*
>
> **One small server that somebody else relies on.** It boots only what its owner signed, runs one
> Linux service that cannot reach the rest of the machine, updates without going backwards, and keeps
> a record of who was given what.
>
> We will have met it when a person outside the project has run it for ninety days. The longer vision
> stands; this is what we do first, and until it is met new work has to serve it.

**Added to *What Success Does Not Mean*:**

> - **Not** a replacement for Windows or Linux on office computers. We have neither the drivers nor
>   the applications, and do not plan them this year.

**Corrected in the same section**, because it is out of date: "We may add a translation layer in
userspace much later" becomes "A translation layer runs in userspace; it will never be a nucleus
concern."

"World's first" goes because it cannot be proved, and it costs belief in the claims that can.

### Proposed text for `roadmap.md`

**A new section between the first release and Phase 3:**

> ## The year's aim — one appliance
>
> Ordered by dependency. As everywhere in this file, the milestones have no dates; the *year* has
> one, on which the lead publishes which rows are met and which are not.
>
> | | Milestone | Done when |
> |---|---|---|
> | **Y1** | **Other people** | Two people who did not write the design have reviewed it (R6), and their findings are published. Three possible users have said, in writing, what they would need. Somebody else has a change merged |
> | **Y2** | **It stays up** | The memory of an ended program is freed; a hosted shell runs 10,000 commands on 256 MB; a machine serves for 30 days without a restart |
> | **Y3** | **It lives on a real machine** | One named, purchasable machine boots from its own disk, keeps its files, takes a DHCP lease and serves TCP |
> | **Y4** | **It boots only what its owner signed** | The key ceremony is done, and that machine refuses an unsigned set (RFC 0091, steps 6 and 7) |
> | **Y5** | **It updates and cannot go back** | An update arrives, is verified, is taken or falls back, and an older set is refused, on that machine (RFC 0100, step 3) |
> | **Y6** | **One Linux service, contained** | One unmodified static server answers over the network for 30 days, with the image, stack and heap of its process placed at random. A test program run in its place, doing its worst, reaches nothing it was not granted |
> | **Y7** | **It can show what it did** | The audit chain's head is kept off the machine, so a cut or edited log is caught by somebody who does not trust the machine |
> | **Y8** | **Somebody relies on it** | A person outside the project runs it for ninety days, and what they found is published |
>
> **Y1 does not wait and nothing waits for it to finish.** If its users say the appliance is wrong,
> the aim is reopened then, not at the end of the year.

**Phase 3** keeps its text; its rows are marked with the milestone each serves. Container images,
virtual machines, RBAC, storage snapshots, encryption at rest and nested IOMMU translation are marked
**after the year's aim**.

**Phase 4** (AI) and **Phase 5** (editions) are marked **paused until Y8**. Nothing already built is
removed: the telemetry plane stays, and "the model advises; the kernel decides" stays the rule.

**Linux compatibility** stops at what Y6 needs. L1's remaining tools are taken when a user from Y1
asks for one; L2 to L4 wait.

### The rule for new work

Until the review date, an RFC names the Y row it serves, or says why it cannot wait. Three things are
always allowed: a security fix, a defect in something already shipped, and work a contributor chose
for themselves. The last matters: people are what the year is for, and turning one away to protect a
plan would defeat it.

## Alternatives considered

| Alternative | Why rejected | Would reconsider if |
|---|---|---|
| Keep the present breadth | Eleven Phase 3 rows and one author; none reaches a user | Several maintainers each owned a row |
| Containers or VMs as the year's product | Far more work than what is left here, against mature systems, before the machine frees memory | Y1's users ask for it |
| AI as the headline | It needs machines in use to learn from, and there are none | Y8 is met |
| A desktop | The largest driver surface and the least different result | Never as the first product |
| A Linux distribution instead | It would reach users sooner. It would also give up the one thing that differs: no program with authority over everything | The contained-service claim fails its own test in Y6 |
| A teaching system only | Honest and useful, and a fallback: it needs Y1 and the guides, and little else | Y1 finds teachers and no operators |
| Rewrite in C | Discards working code and brings back memory errors that Rust mostly prevents | Not foreseen |

## Impact on existing design documents

- `vision.md` and `roadmap.md`: the text above.
- `README.md` line 3 and the website say "AI-native, enterprise operating system". Question 2.
- `ai-native.md`: a line saying its later phases are paused. Its argument is unchanged.
- `security.md`: nothing. Y4 to Y7 are rows it already asks for.

## Security implications

No new authority and no new parser: this changes no code. The order favours gaps `security.md` §1
already ranks. One cost to say aloud: side-channel mitigations stay last, so the appliance must not be
offered for running programs that distrust each other on one machine.

## Performance implications

None claimed. Y2 and Y6 will need measured limits, and the numbers will be published with them.

## Testing plan

Each row ends in a command or a published record. Y2's command count and Y6's containment test become
gates. Y3 to Y5 need the physical machine; their logic is tested on QEMU first, as today. Y1 and Y8
cannot be automated, so their evidence is the reviewers' and users' own words, with their permission.

## Risks

- **Y1 may find nobody.** Then the honest result is that the project is a research and teaching
  system, and the vision should say so.
- **Y3 depends on hardware not yet in hand.** The SR550's own disks are behind a RAID adapter we do
  not drive. A smaller machine may be the better target.
- **Eight rows may still be too many.** If so, cut from the end of Y4 to Y7, never Y1, Y2 or Y8.

## Unresolved questions

For the project lead:

1. **The product.** Is the appliance the right one? *Proposed: yes, subject to Y1.*
2. **The headline.** Should "AI-native" leave the README and website while Phase 4 is paused?
   *Proposed: yes; say it again when it can be shown.*
3. **The machine.** The SR550 with a disk added, or a small machine a reader could buy? *Proposed:
   the small machine, with the SR550 kept as a second.*
4. **Pausing AI and the desktop until Y8.** *Proposed: yes.*
5. **The review date.** *Proposed: twelve months from acceptance.*

## Implementation plan

1. The lead answers the questions, and this RFC is amended to match.
2. `vision.md`, `roadmap.md`, `README.md`, `ai-native.md` and the website change together.
3. `TRACKER.md` gains the Y rows and their status.
4. Y1 starts the same week: the review guide goes to named people.
