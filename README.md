# AegisQ — Quantum-Safe Intelligence (prototype)

From cryptographic visibility to quantum-safe readiness. **Discover. Assess. Simulate. Modernise.**

AegisQ scans source/config files for cryptographic references (RSA, ECC, ECDSA, AES, TLS, X.509), builds a simplified CBOM, ranks findings using data lifetime and migration time (Mosca: X + Y >= Z), and recommends PQC directions (ML-KEM, ML-DSA, SLH-DSA).

## Run
- **Locally:** open `index.html` in Chrome/Edge/Firefox. No server, no internet, no API keys.
- **GitHub Pages:** push this folder, then Settings > Pages > Deploy from branch > `main` / root.

## Demo
1. Discovery Scanner > "Demo: MediVault" (synthetic healthcare project).
2. Walk Inventory, Risk Assessment, Threat Simulator (Z is shared across views), PQC Advisor, Roadmap, Reports (Print > Save as PDF).
3. Live check: upload `aegisq_test_project.zip` (synthetic "PharmaLink" project).

## Honest limits
- A match is evidence of a cryptographic *reference*, not proof it protects production data.
- Simplified CBOM inspired by CycloneDX; not claimed schema-compliant.
- The simulator is a planning model, not a prediction of quantum arrival.
- Data lifetime / migration / criticality come from filename heuristics in this prototype; a real deployment takes them from data owners.
- Uploaded files are read in the browser only; nothing is executed or uploaded anywhere.
- Synthetic data only. No real keys, certificates or patient information.
