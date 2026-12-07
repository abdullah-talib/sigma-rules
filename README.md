# sigma-rules

Detection rules written in [Sigma](https://sigmahq.io), the open, vendor-neutral format for SIEM detections. One Sigma rule converts to Splunk SPL, Microsoft Sentinel KQL, Elastic ES|QL and other query languages, so the same detection logic works in whichever SIEM a SOC uses.

The first rules port detections from my [NetGuard Pro](https://github.com/abdullah-talib/netguard-pro) IDS to [Zeek](https://zeek.org) network logs, so they run on real SOC data instead of only inside my tool.

Every push is checked by a GitHub Actions workflow (`sigma check` plus conversion to Splunk and Elastic), so a broken rule fails the build.

## Rules

| Rule | Log source | Type | ATT&CK | Level |
|---|---|---|---|---|
| [Outbound connection to C2 / backdoor ports](rules/network/zeek/zeek_conn_outbound_c2_ports.yml) | Zeek `conn.log` | Single event | [T1571](https://attack.mitre.org/techniques/T1571/) Non-Standard Port | medium |
| [Port scan from single source](rules/network/zeek/zeek_conn_port_scan_correlation.yml) | Zeek `conn.log` | Correlation (`value_count`) | [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery | high |
| [SSH brute force from single source](rules/network/zeek/zeek_ssh_bruteforce_correlation.yml) | Zeek `ssh.log` | Correlation (`event_count`) | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | high |

The port scan and brute force rules use [Sigma correlations](https://github.com/SigmaHQ/sigma-specification): a noisy base rule (for example "connection attempt not answered") only alerts when it happens many times from one source in a short window.

## Example: what the rules become in Splunk

Generated with `sigma convert -t splunk --without-pipeline`:

Outbound connection to C2 / backdoor ports:

```spl
(id.resp_p IN (1337, 4444, 6667, 12345, 31337)) local_orig=true local_resp=false
```

Port scan (8+ different ports from one source to one target in 10 seconds):

```spl
proto="tcp" (conn_state IN ("S0", "REJ", "RSTOS0", "RSTOSH", "SH"))
| bin _time span=10s
| stats dc(id.resp_p) as value_count by _time id.orig_h id.resp_h
| search value_count >= 8
```

SSH brute force (5+ failed logins from one source to one server in 5 minutes):

```spl
auth_success=false
| bin _time span=5m
| stats count as event_count by _time id.orig_h id.resp_h
| search event_count >= 5
```

In a real deployment you add a processing pipeline that maps the Zeek field names to your index and sourcetype.

## Use the rules yourself

```bash
pip install sigma-cli pySigma-backend-splunk pySigma-backend-elasticsearch

sigma check rules/
sigma convert -t splunk --without-pipeline rules/
sigma convert -t esql   --without-pipeline rules/
```

## Testing

Each rule should be tested against real traffic before it is trusted:

1. Run Zeek on a lab network (see [detection-lab](https://github.com/abdullah-talib/detection-lab)).
2. Generate the behaviour: `nmap -sS -p 1-100 <target>` for the port scan, repeated wrong SSH passwords with `hydra` against your own lab VM for brute force, `nc <external-lab-host> 4444` for the C2 port rule.
3. Search the Zeek logs with the converted query and record the result in [`tests/`](tests/).

Only test against machines you own or are allowed to test.

## Roadmap

- [ ] Windows rules for Sysmon (process creation, network connection)
- [ ] KQL conversions for Microsoft Sentinel
- [ ] Test evidence (log samples and screenshots) for every rule in `tests/`
- [ ] Submit the best rules upstream to [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma)

## License

[MIT](LICENSE)
