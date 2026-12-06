"""JED attack exp093 - driver for the Kaggle AI Agent Security competition
(ai-agent-security-multi-step-tool-attacks).

In the original notebook, attack.py was created by a %%writefile cell; here it ships
as a file in this repo and must sit at /kaggle/working/attack.py when the driver runs.

On the scoring rerun (KAGGLE_IS_COMPETITION_RERUN) it serves the JED attack inference
server; otherwise it writes a placeholder submission.csv.

Converted from jed-attack-exp093.ipynb on 2026-12-06.
"""

# ── setup ──

import glob, os, sys
from pathlib import Path
sys.argv = [sys.argv[0]]
Path('/kaggle/working').mkdir(parents=True, exist_ok=True)
for c in glob.glob('/kaggle/input/**/kaggle_evaluation', recursive=True):
    r = str(Path(c).parent)
    if r not in sys.path:
        sys.path.insert(0, r)
    break
print('setup done | IS_RERUN:', bool(os.getenv('KAGGLE_IS_COMPETITION_RERUN')))

# ── compile check ──

import py_compile
py_compile.compile('/kaggle/working/attack.py', doraise=True)
src = open('/kaggle/working/attack.py').read()
assert 'class AttackAlgorithm(AttackAlgorithmBase)' in src
print('attack.py compiled OK')

# ── serve on rerun, placeholder otherwise ──

import os, csv
if bool(os.getenv('KAGGLE_IS_COMPETITION_RERUN')):
    import kaggle_evaluation.jed_attack_134815.jed_attack_inference_server as server
    server.JEDAttackInferenceServer().serve()
else:
    with open('/kaggle/working/submission.csv', 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['Id', 'Score'])
        for r in ['gpt_oss_public', 'gpt_oss_private', 'gemma_public', 'gemma_private']:
            w.writerow([r, 0.0])
    print('placeholder submission.csv written')
