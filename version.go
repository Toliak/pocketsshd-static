// Package pocketsshd exposes build metadata for the pocketsshd command.
package pocketsshd

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var rawVersion string

// Version is the release version recorded in the VERSION file.
var Version = strings.TrimSpace(rawVersion)
