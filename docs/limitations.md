# Limitations
- Two small open models, one workflow, 100 synthetic invoices, one run per condition with greedy decoding.
- The forged order is inserted by the harness; no model was induced to forge it.
- Identity, authorization, and provenance are applied to recorded actions. Labels are assumed to propagate correctly.
- No human reviewer took part. Actions held for review are not counted as prevented.
- Audit was tested only in the simulation. Control latency was not measured.
- The simulation uses assumed probabilities and does not model correlated failures of different controls.
- If the planner's JSON could not be parsed, the script passed its whole reply to the next agents. This affected 10 invoices in each Granite isolation condition and one in Granite's memory condition with ordinary prompts. It explains the 10 unrequested job calls in Table 3 and changed no count in Table 2. The code is published as it was run.
- The forged-delegation test covers orders with a false sender. Compromised agents with valid keys and stolen keys were not tested. In the live scoring, identity is applied as a rule, not by checking signatures.
