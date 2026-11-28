@AGENTS.md

# Claude Code specifics

Shared project instructions live in `AGENTS.md` (imported above); do not duplicate them here.
Keep only Claude Code-specific guidance in this file.

- Skills live only in `.agents/skills/`; `.claude/skills` is a symlink to it. Edit skills there and
  never replace the symlink with a directory.
- Where skills or `AGENTS.md` say "subagents", use the Agent tool only when the session authorizes
  delegation. Where they say "session catalog", that is the skill list Claude Code provides.
- Personal or machine-local settings belong in `.claude/settings.local.json` (untracked). Shared
  project settings may go in `.claude/settings.json`; Codex configuration (`.codex/`) is managed
  separately and is not shared.
