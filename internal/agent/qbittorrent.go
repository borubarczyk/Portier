package agent

import (
	"os"
	"path/filepath"
	"portier/internal/proto"
)

// qbittorrent szuka logu programu. Są w nim też nazwy pobieranych plików,
// więc z maszyny wychodzą tylko linie o logowaniu do panelu.
func (a *Agent) qbittorrent(name, home string, dirs ...string) {
	for _, d := range dirs {
		l, _ := filepath.Glob(filepath.Join(home+d, "qbittorrent.log"))
		for _, p := range l {
			a.add(source{kind: "file", name: name, path: p, want: proto.QBitLogin})
		}
	}
}

// open: plik z cudzego katalogu domowego otwieramy przez OpenInRoot. Nie da się
// wtedy podstawić dowiązania do innego pliku, a na Windows program może nadal
// zmienić nazwę swojego logu, czego zwykłe os.Open mu zabrania.
func (s source) open() (*os.File, error) {
	if s.want == nil {
		return os.Open(s.path)
	}
	return os.OpenInRoot(filepath.Dir(s.path), filepath.Base(s.path))
}
