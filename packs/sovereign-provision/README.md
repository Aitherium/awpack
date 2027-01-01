# sovereign-provision (`awpack`)

First-party Sovereign Instance Provisioner pack for `awdk`, `awsh`, Aither, Atlas, and Demi.

- **Plan (`sovereign_plan_instance`)**: Dry-run plan returning cloud-init YAML, Compose profiles (`--profile company-brain`), pinned OccupySaaS digests, and provider readiness with zero spend.
- **Deploy (`sovereign_deploy_instance`)**: Fails closed (`decision_card_required`) unless `decision_card_approved=True`.
- **Verify (`sovereign_verify_instance_health`)**: Live `/healthz` check on any deployed sovereign instance.
