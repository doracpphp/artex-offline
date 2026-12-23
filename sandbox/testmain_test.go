package sandbox

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	// Offline mode defaults ON in production; this suite allows and dials public
	// test addresses, so default it OFF here. Offline tests opt back in with
	// t.Setenv("ARTEX_OFFLINE", "1").
	os.Setenv("ARTEX_OFFLINE", "0")
	os.Exit(m.Run())
}
