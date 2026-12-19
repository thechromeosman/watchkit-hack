package main

import (
	"commitguard/guard"
	"os"
)

func main() { os.Exit(guard.Run(os.Args[1:])) }
