# Agent hook event fixtures (docs/M30-agents.md §7.1)

One file per event Snare registers, read 2026-12-17.

**Cursor** — <https://cursor.com/docs/agent/hooks> (served from docs.grok.com/build/agents-window/hooks).
Event fields are the docs' example for that event, verbatim. The fields every event carries
("Common schema": `conversation_id`, `generation_id`, `hook_event_name`, `cursor_version`,
`workspace_roots`, `user_email`, `transcript_path`) are added with plain values, because the
per-event examples leave them out. Placeholders such as `<full terminal command>` are filled in.

- `cursor-preToolUse.json`
- `cursor-beforeShellExecution.json`
- `cursor-beforeMCPExecution.json` (`tool_input` is a JSON string, as documented)
- `cursor-postToolUse.json` (`tool_output` is a JSON string, as documented)

**Codex CLI** — <https://developers.openai.com/codex/hooks> (served from learn.chatgpt.com/docs/hooks)
and the generated schemas it links, `codex-rs/hooks/schema/generated/pre-tool-use.command.input.schema.json`
and `post-tool-use.command.input.schema.json` in github.com/openai/codex. Every field the
schema marks required is present; the docs give no full example, so the values are plain.

- `codex-PreToolUse.json` (a `Bash` call: `tool_input.command`)
- `codex-PreToolUse-apply_patch.json` (`tool_name` stays `apply_patch`; the patch is in `command`)
- `codex-PostToolUse.json`

Every value is fake. Tests put honey and guarded values into copies of these at run time.
