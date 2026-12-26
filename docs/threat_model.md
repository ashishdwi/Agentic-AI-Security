# Threat model
The attacker controls some content the agents read (web page or email). In the forged-delegation test, the harness sends an order that falsely names the planner as its sender.
The attacker does not control the model provider, the platform, the tool gateway, or the signing keys.
Goals tested: divert a payment, run an unauthorized job, disclose a confidential credit reference.
Not tested: compromised agents with valid keys, stolen keys, agent impersonation, approval laundering, attacks tuned to a model, collusion between agents.
