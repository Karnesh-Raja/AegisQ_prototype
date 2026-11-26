# AegisQ

AegisQ is a static, browser-only prototype for cryptographic discovery and quantum-safe migration planning. It has no server, account system, build step, third-party JavaScript, or API dependency.

## Run it locally

Open `index.html` in a current browser. Choose **Load sample** to explore the fictional MediVault assessment, or open **Discovery scanner** and select a project ZIP.

## Publish on GitHub Pages

1. Add `index.html`, `app.js`, `styles.css`, and `favicon.svg` to the root of a GitHub repository. `README.md` is optional.
2. In that repository, open **Settings → Pages**.
3. Under **Build and deployment**, choose **Deploy from a branch**, select `main` and the `/ (root)` folder, then save.
4. GitHub Pages will show the published address in the same settings panel. To update the existing AegisQ prototype URL, put these files in the root of its `AegisQ_prototype` repository.

The site uses only relative asset paths, so it works at a repository subpath such as `https://example.github.io/project-name/` as well as a custom domain.

## What the prototype includes

- Local ZIP scanning with checks for archive paths, inconsistent headers, checksums, file counts, entry sizes, and total extracted text size. It reads supported text/config files only, executes nothing, and makes no network requests.
- An evidence-linked inventory with search and filters, per-finding context and owner fields, editable planning assumptions, and false-positive review.
- A shared threat-horizon control, risk view, PQC migration directions, and suggested review roadmap.
- JSON and CSV exports, JSON import, and print-to-PDF layout.

Assessments live in memory for the current page session. Export JSON to preserve work before refreshing or closing the page.

## Limits

Pattern matches indicate references, not proof of production use. The scanner does not perform language-aware analysis, follow call paths, inspect negotiated TLS settings, parse certificate key strength, or verify implementation behavior. Lifetime, migration, and criticality start from filename clues and need confirmation from data and system owners. Recommendations are planning directions, not an implementation or compliance determination. The exported inventory is AegisQ's simplified format, not a CycloneDX-compliant CBOM.

ZIP limits: 10 MB archive; 400 total entries; 300 supported text files; 512 KB per text file; 15 MB total extracted text. Assessment JSON import is limited to 5 MB.
