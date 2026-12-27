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
	case "reset":
		if len(os.Args) != 3 {
			log.Fatal("Użycie: portier reset LOGIN")
		}
		err = resetAccount(os.Args[2])
	default:
		fmt.Println("Użycie: portier server | agent | demo | reset LOGIN")
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}
