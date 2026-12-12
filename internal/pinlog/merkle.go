// Package pinlog is the public pin log (docs/M22-pin-log.md): a signed, append-only record
// of public MCP servers' tool definitions, its collector, and the client gateways use.
package pinlog

import "crypto/sha256"

// Root is the RFC 6962 Merkle tree hash of leaves: leaf hashes are SHA-256(0x00 || leaf),
// interior nodes SHA-256(0x01 || left || right), split at the largest power of two below n.
func Root(leaves [][]byte) []byte {
	if len(leaves) == 0 {
		h := sha256.Sum256(nil)
		return h[:]
	}
	if len(leaves) == 1 {
		h := sha256.Sum256(append([]byte{0}, leaves[0]...))
		return h[:]
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	l, r := Root(leaves[:k]), Root(leaves[k:])
	h := sha256.Sum256(append(append([]byte{1}, l...), r...))
	return h[:]
}
