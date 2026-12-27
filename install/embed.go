// Package install to skrypty instalujące agenta.
package install

import "embed"

//go:embed install.sh install.ps1
var Files embed.FS
