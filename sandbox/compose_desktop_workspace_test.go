package sandbox

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// On Docker Desktop the panel keeps its data in a named volume. The runner must
// use the same volume for the task workspaces and audit logs: with the base
// file's ./data binds, files written by a worker never reach the panel.
func TestComposeDesktopRunnerSharesPanelData(t *testing.T) {
	raw, err := os.ReadFile("../docker-compose.desktop.yml")
	if err != nil {
		t.Fatal(err)
	}
	var project struct {
		Services map[string]struct {
			Volumes     []any
			Environment map[string]string
		}
	}
	if err := yaml.Unmarshal(raw, &project); err != nil {
		t.Fatal(err)
	}
	panelVolume := ""
	for _, v := range project.Services["artex"].Volumes {
		if s, _ := v.(string); strings.HasSuffix(s, ":/app/data") {
			panelVolume = strings.TrimSuffix(s, ":/app/data")
		}
	}
	if panelVolume == "" {
		t.Fatal("the panel mounts no named volume at /app/data")
	}
	runner := project.Services["artex-runner"]
	for _, c := range []struct{ subpath, env string }{
		{"tasks", "ARTEX_HOST_WORKSPACE_ROOT"},
		{"egress-audit", "ARTEX_HOST_AUDIT_ROOT"},
	} {
		found := false
		for _, v := range runner.Volumes {
			m, _ := v.(map[string]any)
			opts, _ := m["volume"].(map[string]any)
			if m["target"] == "/app/data/"+c.subpath && m["source"] == panelVolume && opts["subpath"] == c.subpath {
				found = true
			}
		}
		if !found {
			t.Errorf("the runner does not mount %s of volume %q at /app/data/%s", c.subpath, panelVolume, c.subpath)
		}
		if want := "_" + panelVolume + "/_data/" + c.subpath + "}"; !strings.HasSuffix(runner.Environment[c.env], want) {
			t.Errorf("%s = %q, want the volume's path ending in %q", c.env, runner.Environment[c.env], want)
		}
	}
}
