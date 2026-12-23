package sandbox

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/doracpphp/artex-offline/offline"
)

func offlinePolicy(t *testing.T, dialed *[]string) *EgressPolicy {
	t.Helper()
	p, err := NewEgressPolicy("1", []string{"example.com", "lab.internal"}, []string{"10.0.0.0/8", "203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "lab.internal" {
			return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	p.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		*dialed = append(*dialed, addr)
		c, s := net.Pipe()
		_ = s.Close()
		return c, nil
	}
	return p
}

// An in-scope public target stays refused in offline mode: the per-task proxy
// is the only way out of a worker, and the panel's firewall does not cover it.
func TestOfflineEgressPolicyRefusesPublicTargets(t *testing.T) {
	t.Setenv(offline.Env, "1")
	var dialed []string
	p := offlinePolicy(t, &dialed)
	for _, host := range []string{"example.com", "203.0.113.7"} {
		_, _, err := p.DialPinned(context.Background(), host, 443, "https-connect")
		if !errors.Is(err, ErrEgressDenied) || !strings.Contains(err.Error(), "offline mode") {
			t.Errorf("DialPinned(%s) = %v, want an offline refusal", host, err)
		}
	}
	// The final dial refuses on its own, whatever chose the address.
	if _, err := p.dialPinnedAddr(context.Background(), "example.com", 443, netip.MustParseAddr("93.184.216.34"), "http"); !errors.Is(err, ErrEgressDenied) {
		t.Errorf("dialPinnedAddr = %v, want an offline refusal", err)
	}
	if len(dialed) != 0 {
		t.Fatalf("dialed %v in offline mode", dialed)
	}
	c, _, err := p.DialPinned(context.Background(), "lab.internal", 443, "https-connect")
	if err != nil {
		t.Fatalf("local target refused: %v", err)
	}
	c.Close()

	t.Setenv(offline.AllowCIDRsEnv, "203.0.113.0/24")
	if c, _, err = p.DialPinned(context.Background(), "203.0.113.7", 443, "https-connect"); err != nil {
		t.Fatalf("allow-listed target refused: %v", err)
	}
	c.Close()

	t.Setenv(offline.Env, "0")
	if c, _, err = p.DialPinned(context.Background(), "example.com", 443, "https-connect"); err != nil {
		t.Fatalf("offline mode off: %v", err)
	}
	c.Close()
}

func TestOfflineEnvIsExplicitAndPartOfTheFingerprint(t *testing.T) {
	t.Setenv(offline.AllowCIDRsEnv, "")
	t.Setenv(offline.Env, "")
	on := offlineFingerprint()
	if env := offlineEnv(); len(env) != 1 || env[0] != [2]string{offline.Env, "1"} {
		t.Fatalf("default posture = %v, want offline on", env)
	}
	t.Setenv(offline.AllowCIDRsEnv, "203.0.113.0/24")
	if offlineFingerprint() == on {
		t.Fatal("the allow list does not change the fingerprint")
	}
	t.Setenv(offline.AllowCIDRsEnv, "")
	t.Setenv(offline.Env, "0")
	if env := offlineEnv(); env[0][1] != "0" || offlineFingerprint() != "" {
		t.Fatalf("offline off is not passed on: %v", env)
	}
}
