## 1. Contents

- `theories/`: the three source models;
- `proofs/`: 15 Tamarin-annotated proof files, one per selected lemma;
- `run_proofs.sh`: independently re-runs every selected lemma;
- `Dockerfile`: the proof environment;

## 2. Mechanically checked properties

| Model | Lemma | Result |
|---|---|---|
| Malicious analyst | `Output_Soundness` | Verified, 10 steps |
| Malicious analyst | `Authority_Unique` | Verified, 2 steps |
| Malicious analyst | `Digest_Binds_Query` | Verified, 2 steps |
| Malicious analyst | `No_Double_Accept` | Verified, 8 steps |
| Malicious analyst | `Stable_Authority_Replay` | Verified, 4 steps |
| Malicious aggregator | `Output_Soundness` | Verified, 5 steps |
| Malicious aggregator | `Authority_Unique` | Verified, 2 steps |
| Malicious aggregator | `Digest_Binds_Query` | Verified, 2 steps |
| Malicious aggregator | `No_Double_Accept` | Verified, 8 steps |
| Malicious aggregator | `Stable_Authority_Replay` | Verified, 4 steps |
| Honest execution | `Verification_Completeness` | Verified as an `exists-trace` lemma, 251 search steps |
| Honest execution | `Authority_Unique` | Verified, 2 steps |
| Honest execution | `Digest_Binds_Query` | Verified, 2 steps |
| Honest execution | `No_Double_Accept` | Verified, 8 steps |
| Honest execution | `Stable_Authority_Replay` | Verified, 4 steps |


## 3. Reproduction

### Requirements
- Tamarin Prover **1.12.0**;
- Maude **3.5.1**.

Build the proof image from this directory:

```bash
docker build -t vn-mife-tamarin-artifact:1.12.0 .
```

Run all proofs:

```bash
./run_proofs.sh
```

**Acknowledgment:**
The authors used generative AI to derive the Tamarin models and proofs from the formal model and proof sketches presented in the paper. All reported proof results were mechanically checked with Tamarin.
