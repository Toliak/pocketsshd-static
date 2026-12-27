package main

import (
	_ "embed"
	"flag"
	"fmt"
	"os"
)

//go:embed completions/_pocketsshd
var zshCompletion string

func completion(args []string) {
	fs := flag.NewFlagSet("completion", flag.ExitOnError)
	_ = fs.Parse(args)

	script, err := completionScript(fs.Args())
	if err != nil {
		fatal(err)
	}
	if _, err := fmt.Fprint(os.Stdout, script); err != nil {
		fatal(err)
	}
}

func completionScript(args []string) (string, error) {
	switch {
	case len(args) == 0:
		return "", fmt.Errorf("completion: shell is required (supported: zsh)")
	case len(args) > 1:
		return "", fmt.Errorf("completion: expected one shell argument")
	}

	switch args[0] {
	case "zsh":
		return zshCompletion, nil
	default:
		return "", fmt.Errorf("completion: unsupported shell %q (supported: zsh)", args[0])
	}
}
