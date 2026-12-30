package main

import (
	"example.com/cases/unknown/stdlib-dispatcher/lib"
	"example.com/cases/unknown/stdlib-dispatcher/receiver"
)

func main() { lib.Sort(receiver.New()) }
