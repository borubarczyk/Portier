package main

import (
	"fmt"
	"log"
	"os"
	_ "time/tzdata"

	"portier/internal/agent"
	"portier/internal/proto"
	"portier/internal/server"
)

func main() {
	log.SetFlags(log.LstdFlags)
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "server":
		err = server.Run(false)
	case "demo":
		err = server.Run(true)
	case "agent":
		err = agent.Run()
	case "version":
		fmt.Println(proto.Version)
	case "health":
		err = server.Health()
	case "restore":
		if len(os.Args) != 3 {
			log.Fatal("Użycie: portier restore KOPIA.zip (przy zatrzymanym serwerze)")
		}
		err = server.Restore(os.Args[2])
	case "reset":
		if len(os.Args) != 3 {
			log.Fatal("Użycie: portier reset LOGIN")
		}
		err = server.ResetAccount(os.Args[2])
	case "reset-ochrona":
		err = server.ResetProtection()
	default:
		fmt.Println("Użycie: portier server | agent | demo | reset LOGIN | reset-ochrona | restore KOPIA.zip")
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}
