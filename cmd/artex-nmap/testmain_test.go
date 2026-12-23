package main

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	// Offline mode defaults ON in production; this suite scans public test
	// addresses through the proxy, so default it OFF here.
	os.Setenv("ARTEX_OFFLINE", "0")
	os.Exit(m.Run())
}
