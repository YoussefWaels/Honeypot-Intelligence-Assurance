# Project development guidelines

These guidelines apply throughout the Honeypot Intelligence & Assurance Workbench repository. Follow the current task's instructions and stop at the requested implementation stage.

## Git and GitHub workflow

- Take responsibility for the project's Git and GitHub workflow using the existing authentication and available tools.
- Work on dedicated feature branches. Verify the current branch and working tree before modifying files, and create or switch branches as needed while preserving existing work.
- Fetch and pull changes as appropriate. Keep local and remote branches synchronized, review incoming changes before integrating them, and preserve teammates' contributions.
- Determine commit points based on completed, successfully tested functionality. Automatically commit completed implementation stages unless explicitly instructed not to commit. Group related changes into meaningful milestones and avoid commits after every small change.
- Run relevant automated tests and configuration validation before committing. Inspect `git status`, review the changes, stage only files relevant to the current task, and inspect the staged diff before creating a commit.
- Use descriptive commit messages that summarize the completed functionality.
- Push completed, reviewed phases to their remote feature branches unless the current task explicitly prohibits pushing.
- Create and manage pull requests as appropriate, including reviewing their changes, checking CI results and addressing review feedback.
- Resolve merge conflicts when the correct resolution is clear and preserves all intended contributions. Request confirmation when the correct resolution is ambiguous.
- Require explicit approval before merging pull requests, deleting branches or performing other destructive operations. Merge approved pull requests and clean up branches only when authorized.
- Never push directly to `main`, force-push, overwrite or discard teammates' changes.
- Report the branch name, commit hashes, push results and relevant pull request status when completing Git or GitHub work.

## Security and development

- Follow the existing project architecture described in `README.md` and `docs/architecture.md`.
- Preserve honeypot network isolation and existing security controls. Use controlled laboratory testing and synthetic credentials only.
- Never stage or commit real secrets, environment files, generated event logs, private SSH keys, runtime data or installed dependencies. The intentionally synthetic laboratory credential fixture may be committed after confirming that it contains no real credentials.
- Keep resource consumption suitable for the development laptop's 8 GB RAM and its Docker resource limits.
- Preserve existing functionality, run relevant automated tests and configuration validation, and document the implementation and verification results.
- Follow the current task's scope and respect explicit instructions about when to commit, push, merge or stop work.
