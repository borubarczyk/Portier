package server

import (
	"embed"

	"portier/internal/proto"
)

//go:embed data/oui.txt.gz
var ouiFile embed.FS

// Nazwy wspólne z agentem, żeby nie powtarzać wszędzie „proto.”.
type (
	Line      = proto.Line
	Batch     = proto.Batch
	Conn      = proto.Conn
	Payload   = proto.Payload
	Event     = proto.Event
	NetFlow   = proto.NetFlow
	NetSample = proto.NetSample
	Neigh     = proto.Neigh
	Listen    = proto.Listen
	Sock      = proto.Sock
)

var (
	env         = proto.Env
	orHost      = proto.OrHost
	isPrivate   = proto.IsPrivate
	privateAddr = proto.PrivateAddr
	parsePrefix = proto.ParsePrefix
	cleanDomain = proto.CleanDomain
	cleanMAC    = proto.CleanMAC
)
