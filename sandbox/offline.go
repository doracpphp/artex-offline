package sandbox

import (
	"net/netip"
	"os"
	"strings"

	"github.com/doracpphp/artex-offline/offline"
)

// Offline mode in the sandbox (docs/offline-toolbox.md §6.4). The egress
// firewall of the panel container does not cover the per-task containers, which
// have network namespaces of their own. A worker sits on an internal network
// whose only way out is its task's egress proxy, so the proxy's policy is the
// boundary there: it refuses every address offline mode does not permit.

// offlineDenied refuses addr when offline mode is on and addr is not local or
// inside ARTEX_OFFLINE_ALLOW_CIDRS. It returns nil while offline mode is off.
func offlineDenied(addr netip.Addr) error {
	if !offline.Enabled() || offline.AllowedAddr(addr) {
		return nil
	}
	return deniedf("offline mode: %s is not a local address. %s", addr, offline.Hint)
}

// offlineEnv is the offline posture the runner hands to an egress proxy. The
// mode is always written out, so that a proxy never depends on its own default.
func offlineEnv() [][2]string {
	mode := "1"
	if !offline.Enabled() {
		mode = "0"
	}
	env := [][2]string{{offline.Env, mode}}
	if cidrs := strings.TrimSpace(os.Getenv(offline.AllowCIDRsEnv)); cidrs != "" {
		env = append(env, [2]string{offline.AllowCIDRsEnv, cidrs})
	}
	return env
}

// offlineFingerprint is the offline posture as part of a proxy's scope
// fingerprint: a proxy started under another posture is replaced, not reused.
// It is empty while offline mode is off, where the allow list has no effect.
func offlineFingerprint() string {
	if !offline.Enabled() {
		return ""
	}
	var b strings.Builder
	for _, kv := range offlineEnv() {
		b.WriteString("\n" + kv[0] + "=" + kv[1])
	}
	return b.String()
}
