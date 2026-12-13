# Phase 2 Cryptanalysis Report: Simplified Bombe Simulator

## 1. Summary of Results

### Intercept A (No Plugboard)
- **Ciphertext:** `CLLRHUOGSYSDBJNMEBPBEVSGHYBSB`
- **Crib:** `WETTERVORHERSAGE`
- **Valid Alignments (No-Self-Encryption):** `[0, 2, 3, 4, 7, 8, 11, 13]`
- **Recovered Key:** Rotor Order `('I', 'II', 'III')`, Initial Windows `'MCK'`, Offset `0`
- **Candidates Found:** 1 unique match across all 140,608 tested combinations (8 offsets × 17,576 windows)
- **Timing:** `1.82 s` (offset 0 only) / `2.67 s` (all 8 valid offsets)
- **Decrypted Plaintext:** `WETTERVORHERSAGEFOLGTAMMORGEN`

### Intercept B (Unknown Plugboard — Guided Windows `AAA`, `PRA`, `ZZZ`)
- **Ciphertext:** `PBFOFEPATRCLANWUMDYLLECSCMBTU`
- **Crib:** `WETTERVORHERSAGE` (Offset `0`)
- **Highest-Degree Test Letter:** `'E'` (degree `5`)
- **Surviving Partial Stops (out of 78 trials):** 1 stop (`0.06 s`)
  - **Window:** `'PRA'` | **Hypothesis:** `S('E') = 'N'`
  - **Inferred Pairs:** `('AT', 'EN', 'RS')`
  - **Fixed Letters:** `('B', 'C', 'F', 'H', 'L', 'O', 'U')`
  - **Checked Edges:** `13` / `16` (`3` unresolved edges in disconnected menu components)
- **Full Verification (`CandidateChecker`):** `matches_crib = True` → `WETTERVORHERSAGEFOLGTAMMORGEN`

## 2. Reflections & Limitations
- **Partial Stops vs. Complete Keys:** Constraint propagation only explores connected components reachable from the test letter. Unvisited edges (`unresolved_edges > 0`) and letters absent from the crib are not constrained, meaning a surviving stop is a hypothesis that must be verified via `CandidateChecker`.
- **Unit Testing:** Added 3 unit tests in `test_bombe_public_simplified.py` (`test_09` invalid crib/offset, `test_10` contradiction & max 10 pairs, `test_11` nonunique candidates on short cribs). All 11 unit tests and 6 doctests pass.
