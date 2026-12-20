// Build this file inside the pinned olcRTC module (cmd/zv-verify).
// The checker reads only a generated test configuration and never runs a session.
package main

import (
    "fmt"
    "os"

    "github.com/openlibrecommunity/olcrtc/internal/app/session"
    "github.com/openlibrecommunity/olcrtc/internal/config"
)

func main() {
    if len(os.Args) != 2 {
        os.Exit(2)
    }
    session.RegisterDefaults()
    file, err := config.Load(os.Args[1])
    if err == nil {
        err = session.Validate(session.ApplyDefaults(config.Apply(file)))
    }
    if err != nil {
        fmt.Fprintln(os.Stderr, err)
        os.Exit(1)
    }
}
