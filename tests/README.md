# Test evidence

One file per rule, named after the rule file. Each test records how the behaviour was generated and what the converted query returned.

## Template

```markdown
# <rule title>

- Rule: rules/network/zeek/<file>.yml
- Date tested:
- Lab setup: (Zeek version, network, attacker and target VMs)

## How the behaviour was generated
(exact command, for example: nmap -sS -p 1-100 10.0.0.20)

## Query used
(converted SPL / KQL / ES|QL)

## Result
- True positive fired: yes / no
- Number of alerts:
- False positives seen during normal traffic:
- Screenshot or log excerpt:

## Tuning notes
```
