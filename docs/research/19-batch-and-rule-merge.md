# Batch migration and rule merge suggestions (features 6, 7) - Dec 2026

## Rule merge safety (analyze.merge_suggestions)
All six vendors evaluate the rule base top-down, first match wins. So joining rule B into rule A moves B's traffic
to A's place (or A's to B's). Both are behaviour-preserving only if no rule between them both matches that traffic
and decides it differently. Those are the "correlation" and "generalization" anomalies in the Al-Shaer / Hamed
taxonomy: two rules overlap partly, so swapping their order changes the policy's effect.

What Ark does:
- It joins only enabled rules that are equal in action, interfaces/zones, NAT and pool, users, schedule, profiles,
  logging, negation and App-ID, and that differ in exactly one of sources, destinations and services.
- A rule in between blocks the move when it is enabled, its action, NAT, pool or profiles differ, and it may match
  the moving traffic. "May match" leans towards yes: an FQDN, geo or VIP address, an IP protocol number, a negated
  match or an unknown name counts as overlapping.
- The merged rule takes the first member's place when the later members can move up. Otherwise it takes the last
  member's place when the earlier members can move down. Two copies of the same rule are left to rules() as
  'redundant'.
- Pairwise work is quadratic. Like rules(), it stops at RULE_CAP rules or after TIME_BUDGET seconds and returns
  `limited: true`.

FortiManager's "consolidated policy" mode is a different thing (one policy table for IPv4 and IPv6, not rule merging).
Its documentation does not state when merging is safe, so Ark uses the anomaly definitions above.

## Batch (batch.py)
- No vendor format is involved. It reuses migrate.detect / read / default_ifmap(suggest=True) / run per file.
- The map file is the same `ark-ifmap.txt` the Map page exports (`source -> target [zone=] [nameif=] [level=]`, `-` =
  leave out).
- A control character in a port or nameif rejects the whole map. A line break in a port name would add a command to a
  script, which is the same rule as `/api/migrate`.
- Zip entry names lose `/ \ : * ? " < > |`, control characters and leading dots. Writer file names hold the source
  hostname, which is untrusted, so this prevents zip-slip on extraction.

Sources:
- [Al-Shaer, Hamed, Boutaba, Hasan: Conflict classification and analysis of distributed firewall policies (IEEE JSAC 2005)](https://rboutaba.cs.uwaterloo.ca/Papers/Journals/2005/Ehab05.pdf)
- [Applying static code analysis to firewall policies for the purpose of anomaly detection (arXiv 1102.1237)](https://arxiv.org/pdf/1102.1237)
- [Policy Advisor paper discussion, Univ. Potsdam tech report 2014](https://www.cs.uni-potsdam.de/bs/research/docs/techreports/2014/l14.pdf)
- [fortinet.fortimanager fmgr_pkg_firewall_consolidated_policy (Ansible docs)](https://docs.ansible.com/ansible/latest/collections/fortinet/fortimanager/fmgr_pkg_firewall_consolidated_policy_module.html)
