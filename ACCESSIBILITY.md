# Accessibility Statement

## Commitment

**Ukemi - DecoyMesh** is committed to keeping its command-line interface, HTTP sidecar diagnostics, and repository documentation accessible to developers and operators using assistive technologies.

Specifically, we design and maintain the project around these practices:

- **Screen-reader-friendly CLI and log output:** Runtime logs use structured plain-text JSON via Go's standard `log/slog` package, and CLI commands (`-version`, `-healthcheck`, `-nginx`, `-shadow`) emit plain text without ANSI color codes, interactive cursor-repositioning UIs, or color-only status cues.
- **No visual-only meaning:** Error messages, exit codes, and configuration validation failures always state the problem explicitly in plain text rather than relying on symbols or formatting alone.
- **Semantic documentation:** Markdown files use structured heading hierarchies, descriptive link text (avoiding bare "click here" links), labeled fenced code blocks, and meaningful alt text for badges and any visual assets.

## Supported Environments

- Standard POSIX terminals and terminal emulators with screen readers
- Screen-reader-compatible Markdown viewers and web browsers viewing GitHub documentation
- Static CLI binaries on Linux and macOS (`amd64` / `arm64`)
- Docker and Docker Compose command-line workflows

## Known Limitations

- **Recorded terminal demos:** Terminal demo scripts (`examples/demo/demo.tape`) and any GIFs rendered from them may advance quickly and are not directly inspectable by screen readers. Every step demonstrated in the recording has a complete plain-text, copy-paste equivalent in [examples/docker/README.md](examples/docker/README.md) and [README.md](README.md).
- **ASCII architecture diagrams:** The high-level routing diagram in [README.md](README.md) uses plain text layout, which is supplemented immediately below it by a structured Markdown table and bullet list explaining every layer and route behavior.

## Reporting Accessibility Barriers

If you encounter an accessibility barrier in our CLI output, error messages, configuration templates, or documentation, please open a [GitHub Issue](https://github.com/cosminbobosea-app/ukemi-decoymesh/issues/new/choose) and apply or mention the **`accessibility`** label. Please include:

- The affected command, document, or workflow
- The assistive technology or environment you are using
- What prevented you from completing the task and any suggested improvement
