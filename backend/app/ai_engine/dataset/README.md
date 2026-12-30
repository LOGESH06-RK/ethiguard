# ETHIGUARD AI Dataset Documentation

## Provenance & Scope
- **Dataset:** `ETHIGUARD Curated Baseline Corpus v1.0`
- **Source:** Manually authored, defensive, educational code snippets in Python, JavaScript, PHP, and Java stored in `curated_dataset.py`.
- **License:** Project-local original educational samples (no GPL/restricted scraped code).
- **Size:** ~190+ unique snippets across 10 balanced classes:
  - `Safe`
  - `SQL Injection` (CWE-89)
  - `Cross-Site Scripting` (CWE-79)
  - `Command Injection` (CWE-78 / CWE-95)
  - `Path Traversal` (CWE-22)
  - `Hardcoded Credentials` (CWE-798)
  - `Weak Cryptography` (CWE-327)
  - `Insecure Authentication` (CWE-287)
  - `Insecure Configuration` (CWE-16 / CWE-502)
  - `Unsafe File Upload` (CWE-434)

## Preprocessing & Leakage Prevention
1. Normalization (strip trailing whitespace, collapse duplicate blank lines).
2. Exact deduplication by normalized lowercase snippet text before train/test splitting.
3. Stratified `train_test_split` (`test_size=0.25`, `random_state=42`) so every category is represented in both sets with zero overlap.
4. TF-IDF vectorizers and feature scalers are fit **strictly on training data**.

## Honest Limitations
- This baseline corpus is compact and designed to verify a genuine end-to-end training, evaluation, persistence, and inference pipeline on Python 3.14.
- Metrics reflect performance on held-out examples from this corpus and do **not** guarantee equivalent accuracy on unseen real-world repositories.
- To train on larger public benchmarks (e.g., NIST Juliet Test Suite, DiverseVul, Big-Vul), load `(code_text, category_label)` tuples into `train_sklearn.py` or `train_tensorflow.py` (Python 3.10–3.12 with TensorFlow).
