package agent

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"portier/internal/proto"
)

const exeExt = ""

// updDir leży obok zapisanych pozycji w logach. Usługa systemd ma tam prawo
// zapisu, a resztę systemu tylko do odczytu.
func updDir() string {
	if updateDir != "" {
		return updateDir
	}
	return filepath.Join(filepath.Dir(proto.Env("PORTIER_STATE", defaultState())), "wersje")
}

func inContainer() bool {
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(f); err == nil && updateDir == "" {
			return true
		}
	}
	return false
}

// safeDir: z tego katalogu uruchamiamy program jako root, więc nikt inny nie
// może w nim ani nad nim pisać.
func safeDir() bool {
	d := updDir()
	if os.MkdirAll(d, 0o700) != nil {
		return false
	}
	for p := d; updateDir == ""; p = filepath.Dir(p) {
		i, err := os.Lstat(p)
		if err != nil || !i.IsDir() {
			return false
		}
		if s, ok := i.Sys().(*syscall.Stat_t); !ok || s.Uid != 0 || i.Mode().Perm()&0o022 != 0 {
			return false
		}
		if p == "/" {
			break
		}
	}
	f, err := os.CreateTemp(d, "proba-*")
	if err != nil {
		return false
	}
	f.Close()
	return os.Remove(f.Name()) == nil
}

// startChild zamienia ten proces w nowszą wersję, więc wraca tylko przy błędzie.
func startChild(file string) error {
	base, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(file, []string{file, "agent"}, append(os.Environ(), childEnv+"="+base))
}

func backToBase() error {
	base := os.Getenv(childEnv)
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, childEnv+"=") {
			env = append(env, e)
		}
	}
	return syscall.Exec(base, []string{base, "agent"}, env)
}

func watchParent() {}
