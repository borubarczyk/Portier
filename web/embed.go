// Package web to pliki panelu wbudowane w program.
package web

import "embed"

//go:embed *.js *.css *.html *.svg *.json *.webmanifest *.txt fonts icons
var Files embed.FS
