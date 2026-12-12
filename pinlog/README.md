# Pin log: the servers listed

`servers.json` is the curated list of public MCP servers that `.github/workflows/pinlog.yml`
lists every day.

- **What each entry holds:** the package, plus any arguments the server needs just to start.
  Never credentials. A server that won't list its tools without one is recorded as a failure.
- **How a server is added:** by pull request. The pull request runs the collection for every
  server, but publishes nothing.
- **A server name belongs to the first package that reported it.** The publish step refuses
  another package reporting the same name.

The log itself is published at <https://danielguillaumont.github.io/snare/pinlog/>. Design:
[docs/M22-pin-log.md](../docs/M22-pin-log.md).
