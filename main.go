package main

import (
	"fmt"
	"log"
	"os"
	_ "time/tzdata"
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
		err = runServer(false)
	case "demo":
		err = runServer(true)
	case "agent":
		err = runAgent()
	case "health":
		err = health()
	case "restore":
		if len(os.Args) != 3 {
			log.Fatal("Użycie: portier restore KOPIA.zip (przy zatrzymanym serwerze)")
		}
		err = restore(os.Args[2])
	case "reset":
		if len(os.Args) != 3 {
			log.Fatal("Użycie: portier reset LOGIN")
		}
		err = resetAccount(os.Args[2])
	default:
		fmt.Println("Użycie: portier server | agent | demo | reset LOGIN | restore KOPIA.zip")
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}
