# AgentEvidenceMarket

A reusable GenLayer evidence-certificate primitive for autonomous agents. Providers submit public, content-addressed evidence for bounded claims. Validators independently fetch every source and reconstruct the complete evidence graph before any certificate is stored.

## Consensus boundary

The contract owns semantic support/refutation, source availability, content fingerprints, evidence-type classification, derived authority domains, duplicate-content detection, thresholds, and the final certificate state. Leader and validator reports must be exactly equal.

## Safety properties

- Provider-supplied confidence and independence labels do not exist.
- Authority identity is derived from each HTTPS hostname.
- Same-domain sources count as one authority; duplicate content blocks certification.
- Declared evidence types must match validator-derived types.
- HTTP errors, invalid hashes, irrelevant evidence, and semantic uncertainty become `INCONCLUSIVE`.
- Any verified refutation yields `REJECTED`.
- A challenge immediately advances the round and closes the old certificate gate.
- Certificate consumers must bind the exact fingerprint and maximum round age.

## API

`create_claim`, `submit_evidence`, `certify_claim`, `challenge_claim`, `get_claim`, `get_certificate`, `verify_certificate`.

Run `genvm-lint check contracts/AgentEvidenceMarket.py` and `npm test`.

## Live deployment

StudioNet contract: [`0xb8BB...e0a3`](https://explorer-studio.genlayer.com/address/0xb8BBf7D6557F1bd67A0c1C5b59c5ec055216e0a3). See [LIVE_PROOFS.md](LIVE_PROOFS.md) for the finalized two-authority certificate and exact source verification.
