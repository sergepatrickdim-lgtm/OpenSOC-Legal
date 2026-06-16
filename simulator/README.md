# Attack Simulator

Generates detectable activity against lab targets for testing the detection engine.

- `brute_force/` — SSH/login brute force simulation (e.g. via Hydra)
- `port_scan/` — port scanning simulation (e.g. via nmap)
- `malware/` — benign artifact simulation using the EICAR test signature (no real malicious payloads)
- `phishing/` — phishing *indicator* simulation (suspicious-click log patterns; no real emails sent)

⚠️ For use only against your own lab environment (LexSOC / isolated VMs). Never run against systems you do not own or have explicit authorization to test.
