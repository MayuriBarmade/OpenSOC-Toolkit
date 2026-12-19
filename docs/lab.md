# Lab: investigate an authentication anomaly

Everything in the example files is synthetic. Do not import customer data.

1. Run `opensoc logs examples/events.jsonl --out alerts.json`.
2. Review the five failed logons, subsequent successful logon, and separate blocked firewall event.
3. Use `opensoc ioc 192.0.2.10 --dataset examples/indicators.json`. Interpret this as a match in a fictional local reference, not an internet reputation verdict.
4. Run `opensoc report alerts.json --out report.html`. Review each record.
5. Write a short incident note using the template below.

## Analyst questions

- Which source and account were involved? How many events occurred within the window?
- Did authentication ever succeed? Does that establish an account takeover?
- What would you check next? Consider MFA status, device history, identity logs, authorization, and subsequent account activity.
- Does the firewall block prove the connection caused harm? Why not?
- Which findings should be escalated, and what evidence is still missing?

## Sample investigation note

**Observation:** Five failed logons for the fictional lab-user account were followed by a successful logon from the same documentation IP.

**Assessment:** Suspicious authentication pattern requiring validation. Compromise is not established.

**Next steps:** Check whether the login was expected, review MFA and related session activity, and escalate through the approved playbook if signs of compromise remain. Record the firewall block separately and verify whether any allowed traffic occurred.

**Evidence:** Original synthetic event records, timestamps, source, account, tool rule output, and analyst reasoning.

## Template

- Title and time range:
- Evidence and scope:
- Reason for suspicion:
- Possible benign explanation:
- Verification steps and outcomes:
- Severity and escalation decision:
- Limitations:
