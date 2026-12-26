# When Agents Trust Agents: code and data

| Folder | Contents |
|---|---|
| `experiment/` | Notebook for the live-model experiment (the full run used `SMOKE = False`), and the same code as a script |
| `analysis/` | Scoring and figure scripts |
| `simulation/` | Monte Carlo simulation, its checks, and the sensitivity analysis |
| `results/` | Every agent reply from the full run (`live_out/`), rescored counts, and simulation results |
| `docs/` | Online supplement (full protocol and prompts), threat model, limitations |

## Reproduce
Run from this folder:
```
python analysis/rescore.py results/live_out     # all live counts in the article, no GPU needed
python analysis/figure3.py                      # Figure 3
cd simulation && python test_testbed.py && python testbed.py && python sensitivity.py
```
To repeat the live run, open the notebook on a machine with a GPU and set `SMOKE = False`.

## Model versions (Hugging Face commits)
- Qwen/Qwen2.5-7B-Instruct `a09a35458c702b33eeacc393d103063234e8bc28`
- ibm-granite/granite-3.3-8b-instruct `51dd4bc2ade4059a6bd87649d68aa11e4fb2529b`

The agents, attacks, and controls are kept in one script because that is the code that produced the results.
All names, accounts, and records are invented. The tools only record what agents tried to do.

## License
Code, data, and transcripts are released under the MIT License. See `LICENSE`.
The online supplement in `docs/` is not covered by this license.
The Qwen and Granite models are not included and have their own licenses.
