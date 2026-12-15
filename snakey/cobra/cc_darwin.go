package cobra

// Cobra does not choose a congestion control on macOS; the system default
// is used.
func setCongestion(fd int, name string) {}

func congestionOf(fd int) string { return "" }
