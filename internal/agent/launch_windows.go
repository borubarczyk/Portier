package agent

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const exeExt = ".exe"

// updDir leży obok programu w Program Files, gdzie pisze tylko administrator.
// W ProgramData mógłby coś podłożyć zwykły użytkownik.
func updDir() string {
	if updateDir != "" {
		return updateDir
	}
	exe, _ := os.Executable()
	if b := os.Getenv(childEnv); b != "" {
		exe = b
	}
	return filepath.Join(filepath.Dir(exe), "wersje")
}

func inContainer() bool { return false }

func safeDir() bool {
	d := updDir()
	pf := os.Getenv("ProgramFiles")
	if updateDir == "" && (pf == "" || !strings.HasPrefix(strings.ToLower(d), strings.ToLower(pf)+`\`)) {
		return false
	}
	if os.MkdirAll(d, 0o700) != nil {
		return false
	}
	f, err := os.CreateTemp(d, "proba-*")
	if err != nil {
		return false
	}
	f.Close()
	return os.Remove(f.Name()) == nil
}

// startChild uruchamia nowszą wersję i czeka, aż się skończy. Windows nie umie
// podmienić działającego procesu, więc baza zostaje jako opiekun.
func startChild(file string) error {
	base, err := os.Executable()
	if err != nil {
		return err
	}
	c := exec.Command(file, "agent")
	c.Env = append(os.Environ(), childEnv+"="+base)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	in, err := c.StdinPipe() // zamknie się razem z bazą, po tym wersja pozna, że ma skończyć
	if err != nil {
		return err
	}
	defer in.Close()
	return c.Run()
}

func backToBase() error { return nil }

func watchParent() {
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}()
}
