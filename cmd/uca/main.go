// Command uca inspects an asset definition without access to wallet keys.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"github.com/bsv8/UniversalCovenantAsset"
)

func run(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: uca DIR [JSON_NAME_TO_HEX [METHOD ARG_HEX...]]")
	}
	p, e := uca.Load(os.DirFS(args[0]))
	if e != nil {
		return e
	}
	if len(args) == 1 {
		fmt.Print(p.Describe())
		return nil
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(args[1]), &fields); err != nil {
		return err
	}
	raw := uca.Asset{}
	for k, v := range fields {
		raw[k], e = hex.DecodeString(v)
		if e != nil {
			return e
		}
	}
	a, e := p.New(raw)
	if e != nil {
		return e
	}
	layout, e := p.DescribeAsset(a)
	if e != nil {
		return e
	}
	fmt.Print(layout)
	l, e := p.Lock(a)
	if e != nil {
		return e
	}
	fmt.Printf("lock (%d bytes) %s\n", len(*l), l.String())
	if len(args) == 2 {
		return nil
	}
	id, e := strconv.Atoi(args[2])
	if e != nil {
		return e
	}
	var values [][]byte
	for _, s := range args[3:] {
		b, e := hex.DecodeString(s)
		if e != nil {
			return e
		}
		values = append(values, b)
	}
	r, e := p.Build(a, id, values...)
	if e != nil {
		return e
	}
	fmt.Printf("state %x\nauthorization %d\npayment %d\n", r.Next, r.Authorization, r.Payment)
	for i, o := range r.Outputs {
		fmt.Printf("output[%d] %x\n", i, o.Bytes())
	}
	return nil
}
func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
