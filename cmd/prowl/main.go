package main

import (
	"github.com/Toren-Linux/prowl/internal/prowl"
	"os"
)

func main() {
	os.Exit(prowl.Run(os.Args[1:], os.Stdout, os.Stderr))
}
