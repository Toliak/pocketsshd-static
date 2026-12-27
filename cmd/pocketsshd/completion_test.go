package main

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompletionScript(t *testing.T) {
	script, err := completionScript([]string{"zsh"})
	if err != nil {
		t.Fatalf("completionScript(zsh): %v", err)
	}
	if script != zshCompletion {
		t.Fatal("completionScript(zsh) did not return embedded script")
	}
	if !strings.HasPrefix(script, "#compdef pocketsshd\n") {
		t.Fatalf("script does not start with #compdef pocketsshd:\n%.80s", script)
	}
	if !strings.HasSuffix(script, "\n") {
		t.Fatal("script does not end with a newline")
	}

	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "missing shell", want: "shell is required"},
		{name: "too many arguments", args: []string{"zsh", "extra"}, want: "expected one shell argument"},
		{name: "unsupported shell", args: []string{"fish"}, want: "unsupported shell"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := completionScript(test.args)
			if err == nil {
				t.Fatal("completionScript succeeded, want error")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %q, want substring %q", err, test.want)
			}
		})
	}
}

func TestCompletionCoversCommandsAndFlags(t *testing.T) {
	for _, command := range []string{"serve", "keygen", "version", "completion"} {
		if !strings.Contains(zshCompletion, command+":") {
			t.Errorf("completion script does not describe command %q", command)
		}
	}

	var serveOpts serveOptions
	var keygenOpts keygenOptions
	var versionOpts versionOptions
	for _, fs := range []*flag.FlagSet{
		serveFlagSet(&serveOpts),
		keygenFlagSet(&keygenOpts),
		versionFlagSet(&versionOpts),
	} {
		fs.VisitAll(func(f *flag.Flag) {
			if !strings.Contains(zshCompletion, "--"+f.Name+"[") {
				t.Errorf("completion script is missing flag --%s", f.Name)
			}
		})
	}

	if !strings.Contains(zshCompletion, "'1:shell:(zsh)'") {
		t.Error("completion script does not complete the completion subcommand argument")
	}
}

func TestCompletionZshSyntax(t *testing.T) {
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh is not available")
	}
	path := filepath.Join(t.TempDir(), "_pocketsshd")
	if err := os.WriteFile(path, []byte(zshCompletion), 0o600); err != nil {
		t.Fatalf("write completion script: %v", err)
	}
	out, err := exec.Command(zsh, "-n", path).CombinedOutput()
	if err != nil {
		t.Fatalf("zsh -n: %v\n%s", err, out)
	}
}
