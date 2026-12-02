# Contributing to ZeroRay

Thanks for your interest. Bug reports, documentation fixes, translations and code are all welcome.

## Before you start

- **Bugs and features:** open an issue first for anything bigger than a small fix, so we can agree on the
  approach. Security problems go through [SECURITY.md](SECURITY.md), never a public issue.
- **The specification is the source of truth.** [docs/spec/zeroray-specification.md](docs/spec/zeroray-specification.md)
  holds the requirements (`FR-*`, `NFR-*`), the architecture and the interface contracts (`IF-1` to `IF-10`).
  If your change contradicts it, say so in the issue; the specification changes first.
- **Design decisions** that the specification does not cover are recorded as ADRs in [docs/adr/](docs/adr/).

## Development setup

You need Go (version in `go.mod`), Node.js 22, Docker and, for the PKCS#11 tests, `softhsm2`.

```sh
make dev          # PostgreSQL, Keycloak with a test realm, the binaries and sample targets
make test         # unit and contract tests
make lint         # gofmt, go vet, golangci-lint, buf lint, contract validation, TypeScript
make generate     # after changing anything in api/
```

The web applications live in `web/portal`, `web/admin` and `web/remote-client`; each has `npm run check`.

## Pull requests

- Keep a pull request to one topic and reference its issue (`Closes #123`).
- Use [Conventional Commits](https://www.conventionalcommits.org/), and name the requirement IDs a change
  covers, for example `fix(dataplane): drop spoofed identity headers (FR-ACC-02)`.
- Add or update tests; test names mention the requirement IDs they cover.
- Update the documentation and, for user-visible text, all seven UI languages (a missing key fails the check).
  If you do not speak a language, copy the English text and say so in the pull request.
- Contracts in `api/` and `internal/contracts/` change only additively unless the issue agreed otherwise.
- No secrets, real hostnames or personal data in code, logs or fixtures.

CI runs on every pull request ([ci/README.md](ci/README.md)); changes to the chart, the data plane, the ray or
the tunnel also need the end-to-end run on k3d, which a maintainer starts with the `full-e2e` label.

## Working with AI agents

ZeroRay was written by AI coding agents, and you are welcome to use them too. [CLAUDE.md](CLAUDE.md) and
[`.claude/agents/`](.claude/agents/) are the instructions the project's agents follow; they work with Claude
Code as they are and are easy to adapt to other tools. You are responsible for what you submit, whoever or
whatever wrote it: read and test it before opening a pull request.

## License

By contributing you agree that your contribution is licensed under the
[GNU Affero General Public License v3.0](LICENSE), the license of the project.

## Code of conduct

Be kind and assume good intent. Harassment, insults and personal attacks are not tolerated in issues, pull
requests or any other project space; maintainers may remove such content and block those responsible.
