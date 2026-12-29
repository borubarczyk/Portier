package agent

func testSystem() *system {
	return &system{a: &Agent{containers: map[string]string{}}, procs: map[string]procInfo{}, files: map[string]string{}}
}
