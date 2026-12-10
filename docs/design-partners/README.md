# Design-partner research kit

**Status:** blocked — no interviews have been performed. This kit exists so a
human maintainer can run the interviews required by the G0 and G1 gates.

The roadmap's wedge must be validated before Phase 2 is authorized: at least
**three interviews** confirming the MSSP/lean-team need for one self-hosted
scanning + management stack, and **five interviews** by the mid-Phase 1 gate.

## Target segments

1. **MSSPs / consultancies** managing 3–50 client organizations, currently
   combining a scanner (ZAP/Burp/Nessus/OpenVAS) with spreadsheets, Jira, and a
   separate reporting tool.
2. **Lean product-security teams** (2–20 people) that need scanning, triage,
   CI gating, and self-hosting without operating a scanner fleet.

## Screener

- [ ] Responsible for vulnerability management or security operations.
- [ ] Uses at least two of: a DAST scanner, a network scanner, an SCA
      scanner, a ticketing system, a reporting tool.
- [ ] Either serves multiple client organizations or runs a product team.
- [ ] Can describe the last finding they triaged end-to-end.
- [ ] Has authority or influence over tool choice.

## Interview guide (30 minutes)

1. Walk me through the last vulnerability report you received and what
   happened to it after it arrived.
2. Which tools produced it, and what did you have to do by hand?
3. Where does the data live, and who is allowed to see another client's or
   team's findings?
4. What breaks when you add a new client organization or a new scanner?
5. How do you decide what to fix first? What evidence would make you trust a
   risk score?
6. What does a client-ready report require today, and how long does it take?
7. What do you run in CI/CD, and what blocks a release?
8. What would make you switch tools? What would make you refuse?
9. What is the deployment constraint: cloud, self-hosted, air-gapped, SSO?
10. What would you pay for, and per what unit (organization, asset, seat)?
11. Who else should I talk to?
12. May I follow up with a beta in exchange for structured feedback?

## Validation thresholds

| Signal                   | Pass condition                                                                              |
| ------------------------ | ------------------------------------------------------------------------------------------- |
| Wedge confirmed          | ≥3 of 5 interviewees describe the scanning + multi-tenant management gap as a top-3 problem |
| Tenant isolation matters | ≥3 require per-client isolation or have a compliance reason                                 |
| Import-first viable      | ≥3 can supply reports from tools on the supported list                                      |
| Willingness to trial     | ≥3 agree to a beta in the next two quarters                                                 |
| Pricing hypothesis       | ≥2 describe a budget line or an existing spend to replace                                   |

## Tracker

| #   | Organization | Segment | Contact | Stage         | Date | Wedge confirmed | Notes |
| --- | ------------ | ------- | ------- | ------------- | ---- | --------------- | ----- |
| 1   |              |         |         | not contacted |      |                 |       |
| 2   |              |         |         | not contacted |      |                 |       |
| 3   |              |         |         | not contacted |      |                 |       |
| 4   |              |         |         | not contacted |      |                 |       |
| 5   |              |         |         | not contacted |      |                 |       |

**Do not fabricate interviews.** Record only real conversations with consent.

## Additions (templates, sample rules, active-partner definition)

- Templates: [consent and data handling](templates/consent-and-data-handling.md),
  [outreach and channels](templates/outreach.md),
  [synthesis](templates/synthesis.md), and
  [beta terms](templates/beta-agreement.md).
- **Sample-diversity rule:** at most three of the five from one segment and at
  least two not personally known to the maintainers.
- **Gate wording:** G0 asks for **at least 3** interviews that confirm the wedge;
  the pass thresholds above are evaluated out of **5** at G1. Do not report G0 as
  met on fewer than three recorded interviews.
- **"Using 3.0-beta"** means the *active design partner* definition in
  [beta-agreement.md](templates/beta-agreement.md).
- Every row in the tracker needs an owner and a date; the maintainer owns
  scheduling and the roll-up.
