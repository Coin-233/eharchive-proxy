package main

import (
	"log"

	"eharchive-proxy/internal/app"
)

func main() {
	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
