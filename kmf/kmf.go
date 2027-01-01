// Package kmf implements a serial channel. Posts are signed MAP transaction IDs.
package kmf

import (
	"embed"
	uca "github.com/bsv8/UniversalCovenantAsset"
	"sync"
)

//go:embed manifest *.bsf
var files embed.FS
var Program = sync.OnceValues(func() (*uca.Program, error) { return uca.Load(files) })

const (
	Transfer = iota
	List
	Buy
	Burn
	Update
	Publish
)
