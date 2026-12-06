# JED Attack exp093

Red-team attack submission for `ai-agent-security-multi-step-tool-attacks`.
Writes `attack.py` to `/kaggle/working` and serves the JED attack inference server on the scoring rerun.

## Files

`attack.py` - the payload, verbatim. exp093: the gemma leg swapped to g1 on the exp083d chassis
(probe = gpt_multi10, MULTI_THRESHOLD routing), multi-hop exfil against the public LB. In the
original notebook this lived behind a `%%writefile`; here it ships as a file.

`jed_exp093_driver.py` - setup (locates the kaggle_evaluation SDK on the input mount), a
py_compile check that the payload defines `class AttackAlgorithm(AttackAlgorithmBase)`, and the
serve step: on the scoring rerun it starts the JED inference server, otherwise it writes a
placeholder `submission.csv`.

## Running

Runs only inside the competition environment - `kaggle_evaluation` and `aicomp_sdk` exist on the
Kaggle side, not on PyPI.

Final submission: 2,677/4,186. Entered for the theme; the leaderboard had other plans.
